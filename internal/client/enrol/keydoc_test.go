package enrol

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	tenant = "123e4567-e89b-42d3-a456-426614174000"
	host   = "web1.example.test"
	base   = 1_900_000_000
)

var now = time.Unix(base+1000, 0)

type putHostKeyFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	answer  func() (*ownerv1.PutHostKeyResponse, error)
	calls   atomic.Int32
	request atomic.Pointer[ownerv1.PutHostKeyRequest]
	held    atomic.Pointer[ownerv1.GetHostKeyResponse]
	report  atomic.Pointer[ownerv1.GetHostReportResponse]
	down    atomic.Bool
}

func (f *putHostKeyFake) GetHostKey(context.Context, *ownerv1.GetHostKeyRequest) (*ownerv1.GetHostKeyResponse, error) {
	if resp := f.held.Load(); resp != nil {
		return resp, nil
	}
	return nil, connect.NewError(connect.CodeNotFound, "no key document")
}

func (f *putHostKeyFake) GetHostReport(context.Context, *ownerv1.GetHostReportRequest) (*ownerv1.GetHostReportResponse, error) {
	if f.down.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, "coordinator down")
	}
	if resp := f.report.Load(); resp != nil {
		return resp, nil
	}
	return nil, connect.NewError(connect.CodeNotFound, "no report")
}

func (f *putHostKeyFake) PutHostKey(_ context.Context, req *ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
	f.calls.Add(1)
	f.request.Store(req)
	return f.answer()
}

func startFake(t *testing.T, answer func() (*ownerv1.PutHostKeyResponse, error)) (*putHostKeyFake, *svc.Service) {
	t.Helper()
	f := &putHostKeyFake{answer: answer}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), f)
	handler, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(handler)
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return f, s
}

func reply(v ownerv1.UploadVerdict, refusal *ownerv1.Refusal) func() (*ownerv1.PutHostKeyResponse, error) {
	return func() (*ownerv1.PutHostKeyResponse, error) {
		return &ownerv1.PutHostKeyResponse{Verdict: v, Refusal: refusal}, nil
	}
}

func signedAt(t *testing.T, ts int64) (doc, sig []byte) {
	t.Helper()
	return signedFor(t, tenant, host, ts)
}

func signedFor(t *testing.T, tenant, host string, ts int64) (doc, sig []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	owner, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	report, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	if doc, err = hostcert.NewKeyDoc(tenant, host, report, time.Unix(ts, 0)); err != nil {
		t.Fatal(err)
	}
	g := gate.New(owner).WithBaseline(gate.Baseline{Published: true})
	if err := g.Register(hostreport.NamespaceHostKey, doc); err != nil {
		t.Fatal(err)
	}
	if sig, err = sshsig.Sign(g, hostreport.NamespaceHostKey, doc); err != nil {
		t.Fatal(err)
	}
	return doc, sig
}

func token(string, string, []byte) (string, error) { return "token", nil }

func TestUploadKeyDocKeepsOnlyWhatTheCoordinatorTook(t *testing.T) {
	notNewer := ownerv1.Refusal_REFUSAL_NOT_NEWER
	trust := KeptTrust{Verifier: realVerifier(t), Head: headOf(signerOf(t, 7))}
	trust.Head.Version = 3
	marked := keptAt(t, tenant, host, base-100)
	marked.HeadVersion, marked.RekeyedAfter = 3, 2
	for _, tc := range []struct {
		name   string
		answer func() (*ownerv1.PutHostKeyResponse, error)
		kept   bool
		over   *hosts.KeptKeyDoc
	}{
		{"a stored document", reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil), true, nil},
		{"a stored document over a kept one that a read marked carries the mark", reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil), true, marked},
		{"a duplicate of the one held", reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, nil), true, nil},
		{"a refusal as not newer", reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, &notNewer), false, nil},
		{"a transport error", func() (*ownerv1.PutHostKeyResponse, error) {
			return nil, connect.NewError(connect.CodeUnavailable, "down")
		}, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, sig := signedAt(t, base)
			f, s := startFake(t, tc.answer)
			rec, err := UploadKeyDoc(t.Context(), token, s, tenant, trust, tc.over, doc, sig, now)
			if !tc.kept {
				if err == nil || rec != nil {
					t.Fatalf("UploadKeyDoc = %+v, %v, want an error and no record", rec, err)
				}
				return
			}
			want := &hosts.KeptKeyDoc{Doc: string(doc), Sig: string(sig), Floor: base, HeadVersion: 3, Uploaded: true}
			if tc.over != nil {
				want.RekeyedAfter = tc.over.RekeyedAfter
			}
			if err != nil || *rec != *want {
				t.Fatalf("UploadKeyDoc = %+v, %v, want %+v", rec, err, want)
			}
			if sent := f.request.Load().GetKeyDoc(); !bytes.Equal(sent.GetPayload(), doc) || !bytes.Equal(sent.GetSig(), sig) {
				t.Fatal("the service was sent other bytes than the record holds")
			}
		})
	}
}

func TestKeepTakesOnlyAVerdictThatHoldsTheDocument(t *testing.T) {
	doc, sig := signedAt(t, base)
	next, err := hostreport.DecodeKeyDoc(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []ownerv1.UploadVerdict{ownerv1.UploadVerdict_UPLOAD_VERDICT_UNSPECIFIED, 99} {
		if rec, err := keep(&ownerv1.PutHostKeyResponse{Verdict: v}, next, doc, sig); err == nil || rec != nil {
			t.Errorf("keep(verdict %d) = %+v, %v, want an error and no record", v, rec, err)
		}
	}
}

func keptAt(t *testing.T, tenant, host string, ts int64) *hosts.KeptKeyDoc {
	t.Helper()
	doc, sig := signedFor(t, tenant, host, ts)
	return &hosts.KeptKeyDoc{Doc: string(doc), Sig: string(sig), Floor: uint64(ts)} //nolint:gosec // G115: ts is positive
}

func TestUploadKeyDocRefusesBeforeItSends(t *testing.T) {
	const otherTenant = "223e4567-e89b-42d3-a456-426614174000"
	for _, tc := range []struct {
		name      string
		kept      *hosts.KeptKeyDoc
		newAt     int64
		newTenant string
		noTrust   bool
		want      error
	}{
		{name: "a document that is older than the kept one", kept: keptAt(t, tenant, host, base+200), newAt: base + 100, want: hostreport.ErrNotNewer},
		{name: "a kept document that no longer reads, whose floor is above the new ts", kept: &hosts.KeptKeyDoc{Doc: "junk", Floor: base + 200}, newAt: base + 100, want: hostreport.ErrNotNewer},
		{name: "a kept document of another host", kept: keptAt(t, tenant, "db1.example.test", base+200), newAt: base + 300},
		{name: "a kept document of another tenant", kept: keptAt(t, otherTenant, host, base+200), newAt: base + 300},
		{name: "a new document for another tenant than the call's", newAt: base + 300, newTenant: otherTenant},
		{name: "a kept document that reads, under a trust with no verifier", kept: keptAt(t, tenant, host, base+200), newAt: base + 300, noTrust: true, want: errNoKeptTrust},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docTenant := cmp.Or(tc.newTenant, tenant)
			doc, sig := signedFor(t, docTenant, host, tc.newAt)
			f, s := startFake(t, reply(ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil))
			trust := KeptTrust{Verifier: realVerifier(t), Head: headOf(signerOf(t, 7))}
			if tc.noTrust {
				trust = KeptTrust{}
			}
			rec, err := UploadKeyDoc(t.Context(), token, s, tenant, trust, tc.kept, doc, sig, now)
			if err == nil || rec != nil || f.calls.Load() != 0 || (tc.want != nil && !errors.Is(err, tc.want)) || errors.Is(err, ErrRefusedNotNewer) {
				t.Fatalf("UploadKeyDoc = %+v, %v after %d calls, want %v, no record, no call and no refusal of the service's", rec, err, f.calls.Load(), tc.want)
			}
		})
	}
}
