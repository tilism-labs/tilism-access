package publish

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type redeemFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	mu        sync.Mutex
	redeemed  []*ownerv1.RedeemJoinCodeRequest
	created   []http.Header
	createErr error
	head      string
	serve     ownerv1connect.OwnerServiceHandler
}

func (f *redeemFake) CreateJoinRequest(context.Context, *ownerv1.CreateJoinRequestRequest) (*ownerv1.CreateJoinRequestResponse, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	open := ownerv1.JoinRequestState_JOIN_REQUEST_STATE_OPEN
	return &ownerv1.CreateJoinRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, State: &open}, nil
}

func (f *redeemFake) creates() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.created)
}

var redeemHandle = strings.Repeat("Q", 43)

func (f *redeemFake) RedeemJoinCode(_ context.Context, req *ownerv1.RedeemJoinCodeRequest) (*ownerv1.RedeemJoinCodeResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redeemed = append(f.redeemed, req)
	head := joinAnchorHash
	if f.head != "" {
		head = f.head
	}
	return &ownerv1.RedeemJoinCodeResponse{Handle: redeemHandle, Tenant: exampleTenant, HeadVersion: 7, HeadHash: head,
		AdminLabels: []string{"laptop", "phone"}, CreatedAt: 1_700_000_000}, nil
}

func startRedeemFake(t *testing.T, f *redeemFake) (url, pin string) {
	t.Helper()
	server := wire.NewServer()
	var h ownerv1connect.OwnerServiceHandler = f
	if f.serve != nil {
		h = f.serve
	}
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), h)
	handler, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := coordinatorCert()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/CreateJoinRequest") {
			f.mu.Lock()
			f.created = append(f.created, r.Header.Clone())
			f.mu.Unlock()
		}
		handler.ServeHTTP(w, r)
	}))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, svc.LeafPin(cert.Certificate[0]).String()
}

func TestTheRedeemUsesTheVerifierOnceAndShowsTheAccountAsTheServicesWord(t *testing.T) {
	fake := &redeemFake{}
	r := signinBeginRig(t)
	r.in.Confirmed.URL, r.in.Confirmed.Pin = startRedeemFake(t, fake)
	ctx := signer.WithCallbacks(t.Context(), r.app.sign, signertest.Check)
	if err := r.publisher.SigninJoin(ctx, r.in); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(r.paths.Owner, localstate.SigninJoinVerifierFile))
	if err != nil {
		t.Fatal(err)
	}
	var run signinJoinRun
	if err := json.Unmarshal(raw, &run); err != nil {
		t.Fatal(err)
	}
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte(strings.Repeat("g", 43)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.in.SigninJoin, r.in.Confirmed, r.in.Owner = &machine.SigninJoinFlags{Finish: true, AppCodeFile: codeFile}, machine.ConfirmedAccount{}, machine.OwnerKey{App: true}
	wantDocs := []string{
		`{"v":1,"account":{"verified":false,"tenant":"` + exampleTenant + `","name":"` + exampleTenant[:8] + `","created_at":"2023-11-14T22:13:20Z","admin_labels":["\"laptop\"","\"phone\""]},"stop":"confirm-account"}`,
		`{"v":1,"account":null,"stop":"expired"}`,
	}
	for i, want := range wantDocs {
		var stdout, stderr bytes.Buffer
		r.publisher.Admin.Out, r.publisher.Admin.Err = &stdout, &stderr
		if err := r.publisher.SigninJoin(ctx, r.in); !errors.Is(err, machine.ErrSetupWaiting) || strings.TrimSpace(stdout.String()) != want {
			t.Fatalf("finish %d = %v with %s, want %s", i+1, err, stdout.String(), want)
		}
		if strings.Contains(stdout.String()+stderr.String(), redeemHandle) {
			t.Fatalf("finish %d printed the handle", i+1)
		}
	}
	if len(fake.redeemed) != 1 || fake.redeemed[0].GetCodeVerifier() != run.Verifier {
		t.Fatalf("the service redeemed %d codes, want 1 under the begin's verifier", len(fake.redeemed))
	}
	if _, err := os.Stat(filepath.Join(r.paths.Owner, localstate.SigninJoinHandleFile)); err != nil {
		t.Errorf("the handle file: %v", err)
	}
}
