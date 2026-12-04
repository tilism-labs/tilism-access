package publish

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

func redeemedRig(t *testing.T, fake *redeemFake) (*joinRig, context.Context) {
	t.Helper()
	r := signinBeginRig(t)
	answer := scriptedLine(sealKeyNamed(t, "desktop"))
	r.app.sealPub = &answer
	r.in.Confirmed.URL, r.in.Confirmed.Pin = startRedeemFake(t, fake)
	ctx := signer.WithCallbacks(t.Context(), r.app.sign, signertest.Check)
	if err := r.publisher.SigninJoin(ctx, r.in); err != nil {
		t.Fatal(err)
	}
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte(strings.Repeat("g", 43)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.in.SigninJoin, r.in.Confirmed, r.in.Owner = &machine.SigninJoinFlags{Finish: true, AppCodeFile: codeFile}, machine.ConfirmedAccount{}, machine.OwnerKey{App: true}
	if err := r.publisher.SigninJoin(ctx, r.in); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the redeem = %v", err)
	}
	if fake.creates() != 0 {
		t.Fatal("the redeem sent a join request before the owner's yes")
	}
	r.in.SigninJoin, r.in.Confirmed = &machine.SigninJoinFlags{Finish: true}, machine.ConfirmedAccount{Tenant: exampleTenant}
	return r, ctx
}

func TestTheYesSendsTheJoinRequestOnceUnderTheHandleAlone(t *testing.T) {
	tests := []struct {
		name      string
		tenant    string
		createErr error
		late      bool
		stop      string
		sends     int
	}{
		{"the yes", exampleTenant, nil, false, signinStopSent, 1},
		{"another tenant", "123e4567-e89b-42d3-a456-426614174000", nil, false, "", 0},
		{"an open request of the same identity", exampleTenant, connect.NewError(connect.CodeAlreadyExists, "open"), false, signinStopAlreadyOpen, 1},
		{"a handle past its life", exampleTenant, nil, true, signinStopExpired, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &redeemFake{createErr: tc.createErr}
			r, ctx := redeemedRig(t, fake)
			r.in.Confirmed.Tenant = tc.tenant
			if tc.late {
				r.publisher.Admin.Now = func() time.Time { return time.Now().Add(handleLife) }
			}
			var stdout bytes.Buffer
			r.publisher.Admin.Out = &stdout
			err := r.publisher.SigninJoin(ctx, r.in)
			_, handleErr := os.Stat(filepath.Join(r.paths.Owner, localstate.SigninJoinHandleFile))
			switch {
			case tc.stop == "":
				if !errors.Is(err, machine.ErrUsage) || handleErr != nil {
					t.Fatalf("SigninJoin = %v and the handle file %v, want a usage error that keeps it", err, handleErr)
				}
			case !errors.Is(err, machine.ErrSetupWaiting) || !strings.Contains(stdout.String(), `"stop":"`+tc.stop+`"`):
				t.Fatalf("SigninJoin = %v with %s, want the stop %s", err, stdout.String(), tc.stop)
			case !errors.Is(handleErr, os.ErrNotExist):
				t.Fatalf("the handle file is still there: %v", handleErr)
			}
			if fake.creates() != tc.sends {
				t.Fatalf("the service read %d join requests, want %d", fake.creates(), tc.sends)
			}
			for _, h := range fake.created {
				if h.Get(coordinator.HandleHeader) != redeemHandle || h.Get(readauth.Header) != "" || h.Get(readauth.CallHeader) != "" {
					t.Fatalf("CreateJoinRequest carried handle %t, read token %t, call token %t", h.Get(coordinator.HandleHeader) != "", h.Get(readauth.Header) != "", h.Get(readauth.CallHeader) != "")
				}
			}
			if rec, found, err := join.ReadSigninJoin(r.paths.Owner); tc.sends == 1 && (err != nil || !found || rec.Tenant != exampleTenant || len(rec.Sig) == 0) {
				t.Errorf("the record = %+v, %t, %v, want the signed request of the account", rec.RequestID, found, err)
			}
		})
	}
}
