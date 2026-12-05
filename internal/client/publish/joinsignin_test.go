package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

func signinBeginRig(t *testing.T) *joinRig {
	t.Helper()
	r := newJoinRig(t, true)
	r.in.DeviceJoin = nil
	r.in.SigninJoin = &machine.SigninJoinFlags{Begin: true, Console: "https://console.example.test"}
	r.in.Confirmed = machine.ConfirmedAccount{URL: joinURL, Pin: joinPin}
	r.in.Owner = machine.OwnerKey{App: true, Label: "desktop"}
	return r
}

func TestTheBeginKeepsTheVerifierAndPrintsOnlyItsChallengesAddress(t *testing.T) {
	r := signinBeginRig(t)
	var stdout, stderr bytes.Buffer
	r.publisher.Admin.Out, r.publisher.Admin.Err = &stdout, &stderr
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
	challenge, err := readauth.S256(run.Verifier)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut := stdout.String(), stderr.String()
	want := `"url":"https://console.example.test/signin/app?client=iphone&purpose=join&code_challenge=` + challenge + `"`
	if !strings.Contains(out, want) || strings.Contains(out+errOut, run.Verifier) {
		t.Fatalf("the begin printed %q and %q, want the address with the challenge and never the verifier", out, errOut)
	}
	if run.URL != joinURL || run.Label != "desktop" {
		t.Errorf("the run file keeps %s and %s, want the confirmed service and the label", run.URL, run.Label)
	}
}

func TestTheBeginRefusesAJoinThatHasNotEnded(t *testing.T) {
	tests := []struct {
		name string
		rig  func(t *testing.T) (*joinRig, context.Context)
		want error
	}{
		{"an invite's join with no end", func(t *testing.T) (*joinRig, context.Context) {
			r := signinBeginRig(t)
			r.writeRecord(t, strings.Repeat("3f", 16), func(rec *join.DeviceJoinRecord) { rec.End = "" })
			return r, signer.WithCallbacks(t.Context(), r.app.sign, signertest.Check)
		}, errSigninJoinInvite},
		{"a sign-in join whose request was sent", func(t *testing.T) (*joinRig, context.Context) {
			w := newSigninWorld(t, false)
			w.in.SigninJoin = &machine.SigninJoinFlags{Begin: true, Console: "https://console.example.test"}
			w.in.Confirmed = machine.ConfirmedAccount{URL: joinURL, Pin: joinPin}
			w.in.Owner = machine.OwnerKey{App: true, Label: "desktop"}
			return w.joinRig, w.ctx
		}, errSigninJoinLive},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, ctx := tc.rig(t)
			if err := r.publisher.SigninJoin(ctx, r.in); !errors.Is(err, tc.want) {
				t.Fatalf("SigninJoin = %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(r.paths.Owner, localstate.SigninJoinVerifierFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the run file exists after a refusal: %v", err)
			}
		})
	}
}
