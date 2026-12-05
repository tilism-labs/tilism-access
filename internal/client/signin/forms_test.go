package signin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/handoff"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

func TestTheAppsFormsSignEachChangeInTheSignersWindow(t *testing.T) {
	add := func(rec *ownerv1.MethodRecord, inCall bool) func(*world, Owner) error {
		return func(w *world, o Owner) error {
			w.co.record, w.terminalSigner = rec, inCall
			o.Approval = SignerWindow(inCall)
			client := handoff.ClientMac
			if inCall {
				client = handoff.ClientIPhone
			}
			page, err := o.Start(t.Context(), rec.GetProvider(), client)
			if err != nil {
				return err
			}
			want, err := handoff.AppURL(handoff.Input{Console: site, Purpose: handoff.PurposeAdd, Tenant: tenant, Run: runID, Challenge: w.co.challenge}, client)
			if err != nil || page != want {
				t.Errorf("Start answered %q, %v, want %q", page, err, want)
			}
			if err := o.Finish(t.Context(), code); err != nil {
				return err
			}
			w.assertNoSecret(strings.Replace(page, "&run="+runID, "", 1))
			if strings.Contains(page, w.co.starts[0].GetChange()) {
				t.Errorf("the address %q holds the change ID", page)
			}
			return nil
		}
	}
	remove := func(id string) func(*world, Owner) error {
		return func(w *world, o Owner) error { return o.RemoveMethod(t.Context(), id) }
	}
	toggle := func(on bool) func(*world, Owner) error {
		return func(w *world, o Owner) error { return o.Toggle(t.Context(), on) }
	}
	for _, tt := range []struct {
		name string
		run  func(*world, Owner) error
		op   string
	}{
		{"an add of google on the Mac", add(googleRecord("owner@example.com"), false), readauth.OpAdd},
		{"an add of github on the Mac", add(githubRecord("octo-cat"), false), readauth.OpAdd},
		{"an add of a passkey on the Mac", add(passkeyRecord(), false), readauth.OpAdd},
		{"an add of google in a call", add(googleRecord("owner@example.com"), true), readauth.OpAdd},
		{"an add of github in a call", add(githubRecord(""), true), readauth.OpAdd},
		{"an add of a passkey in a call", add(passkeyRecord(), true), readauth.OpAdd},
		{"a removal of the sign-up's google identity", remove(strings.Repeat("a", 32)), readauth.OpRemove},
		{"a removal of a github identity", remove(strings.Repeat("b", 32)), readauth.OpRemove},
		{"a removal of an apple identity", remove(strings.Repeat("c", 32)), readauth.OpRemove},
		{"a removal of a passkey", remove(strings.Repeat("d", 32)), readauth.OpRemove},
		{"the providers off", toggle(false), readauth.OpDisableProviders},
		{"the providers on", toggle(true), readauth.OpEnableProviders},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.methods = &ownerv1.ListSignInMethodsResponse{Methods: listedMethods(), ProvidersOn: true, AccountCreatedAt: appliedAt}
			if err := tt.run(w, w.appOwner()); err != nil {
				t.Fatalf("the form = %v", err)
			}
			if _, _, applies := w.co.counts(); applies != 1 {
				t.Fatalf("%d applies, want 1", applies)
			}
			c, err := readauth.ParseMethodChange(w.co.applies[0])
			if err != nil || c.Op != tt.op || c.Aud != audOf(t, w) {
				t.Errorf("the sent document is %+v, %v, want op %s for this account", c, err, tt.op)
			}
			if strings.Contains(w.out.String(), "This device is about to sign") {
				t.Errorf("the form showed the terminal's screen:\n%s", w.out.String())
			}
			w.assertNoSecret(w.out.String())
		})
	}
}

func TestAnAppsFormThatCantSignSignsNothing(t *testing.T) {
	begin := func(w *world, o Owner) error {
		_, err := o.Start(t.Context(), "google", handoff.ClientMac)
		return err
	}
	for _, tt := range []struct {
		name                      string
		edit                      func(*world)
		run                       func(*world, Owner) error
		want                      error
		starts, finishes, applies int
		recordKept                bool
	}{
		{"a device whose admin key is a key file starts no add", func(w *world) { w.terminalSigner = true }, begin, ErrTerminalSigner, 0, 0, 0, false},
		{"a key that the head doesn't hold starts no add", func(w *world) { w.admin = newSigner(t) }, begin, ErrNotAdminKey, 0, 0, 0, false},
		{"a device whose admin key is a key file signs no removal", func(w *world) { w.terminalSigner = true }, func(w *world, o Owner) error {
			return o.RemoveMethod(t.Context(), strings.Repeat("a", 32))
		}, ErrTerminalSigner, 0, 0, 0, false},
		{"a finish on a device that can no longer sign spends no code and keeps the record", func(*world) {}, func(w *world, o Owner) error {
			if err := begin(w, o); err != nil {
				return err
			}
			w.terminalSigner = true
			return o.Finish(t.Context(), code)
		}, ErrTerminalSigner, 1, 0, 0, true},
		{"a finish on an owner state of another tenant redeems nothing", func(*world) {}, func(w *world, o Owner) error {
			if err := begin(w, o); err != nil {
				return err
			}
			w.acct.Tenant = "11111111-2222-4333-8444-555555555555"
			return o.Finish(t.Context(), code)
		}, ErrNoRun, 1, 0, 0, false},
		{"a second finish redeems nothing", func(*world) {}, func(w *world, o Owner) error {
			if err := begin(w, o); err != nil {
				return err
			}
			if err := o.Finish(t.Context(), code); err != nil {
				return err
			}
			return o.Finish(t.Context(), code)
		}, ErrNoRun, 1, 1, 1, false},
		{"a removal of an ID that the list doesn't hold", func(*world) {}, func(w *world, o Owner) error {
			return o.RemoveMethod(t.Context(), strings.Repeat("e", 32))
		}, ErrNotListed, 0, 0, 0, false},
		{"a rate limit on a removal is a refusal and not a full account", func(w *world) {
			w.co.answers = []applyAnswer{{err: connect.NewError(connect.CodeResourceExhausted, "rate limit")}}
		}, func(w *world, o Owner) error {
			return o.RemoveMethod(t.Context(), strings.Repeat("a", 32))
		}, ErrRefused, 0, 0, 1, false},
		{"a change whose answers are both lost", func(w *world) { w.co.answers = []applyAnswer{{dropAfterApply: true}, {dropAfterApply: true}} },
			func(w *world, o Owner) error { return o.Toggle(t.Context(), false) }, ErrUnknownOutcome, 0, 0, 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.record = googleRecord("owner@example.com")
			w.co.methods = &ownerv1.ListSignInMethodsResponse{Methods: listedMethods(), ProvidersOn: true, AccountCreatedAt: appliedAt}
			tt.edit(w)
			err := tt.run(w, w.appOwner())
			if !errors.Is(err, tt.want) {
				t.Fatalf("the form = %v, want %v", err, tt.want)
			}
			if _, ok := Stop(err); !ok {
				t.Errorf("%v is no stop of the table", err)
			}
			starts, finishes, applies := w.co.counts()
			if starts != tt.starts || finishes != tt.finishes || applies != tt.applies {
				t.Errorf("%d starts, %d finishes and %d applies, want %d, %d and %d", starts, finishes, applies, tt.starts, tt.finishes, tt.applies)
			}
			if _, err := os.Lstat(filepath.Join(w.dir, localstate.SigninAddRunFile)); (err == nil) != tt.recordKept {
				t.Errorf("the record of the run is there: %v, want %v", err == nil, tt.recordKept)
			}
			w.assertNoSecret(w.out.String(), err.Error())
		})
	}
}
