package publish

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (w *joinWorld) stopID(t *testing.T) string {
	t.Helper()
	if w.out.Len() == 0 {
		return ""
	}
	if doc := w.doc(t); doc.Stop != nil {
		return *doc.Stop
	}
	return ""
}

func waitAtReveal(t *testing.T, w *joinWorld) {
	t.Helper()
	if err := w.run(t, nil); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the first run = %v, want it to wait at exit 3", err)
	}
}

func TestAnExitAfterTheRecordPrintsTheDocumentOfItsStop(t *testing.T) {
	serviceFails := func(a *deviceAgent) { a.getErr = connect.NewError(connect.CodeInternal, "the service failed") }
	tests := []struct {
		name     string
		setup    func(t *testing.T, w *joinWorld) func(step string) error
		want     string
		recorded bool
		says     string
		example  int
	}{
		{name: "a call to the service that fails, once the join stood", setup: func(t *testing.T, w *joinWorld) func(string) error {
			waitAtReveal(t, w)
			w.agent.script(serviceFails)
			return nil
		}, want: stopService, says: "the service failed", example: 10},
		{name: "a signer that fails to sign", setup: func(t *testing.T, w *joinWorld) func(string) error {
			w.admin.set(t, signertest.FaultEnv, signertest.FaultFail)
			return nil
		}, want: stopSigner},
		{name: "an owner state that can't be read", setup: func(_ *testing.T, w *joinWorld) func(string) error {
			return func(step string) error {
				if step != "invite" {
					return nil
				}
				return os.WriteFile(filepath.Join(w.paths.Owner, localstate.StateFile), []byte("not a state"), 0o600)
			}
		}, want: stopState},
		{name: "a stop that no step names", setup: func(*testing.T, *joinWorld) func(string) error { return stopAt("join") }, want: stopOther},
		{name: "a run that its caller cut short", setup: func(t *testing.T, w *joinWorld) func(string) error {
			ctx, cancel := context.WithCancel(t.Context())
			w.ctx = ctx
			return func(step string) error {
				if step == "stood" {
					cancel()
				}
				return nil
			}
		}, want: stopOther},
		{name: "an owner state that holds no key of the record's label, on a rerun", setup: func(t *testing.T, w *joinWorld) func(string) error {
			waitAtReveal(t, w)
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			s.Keys = nil
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			return nil
		}, want: stopOther},
		{name: "a read key that is locked, which exits 77 with no document", setup: func(*testing.T, *joinWorld) func(string) error {
			return func(step string) error {
				if step == "join" {
					return fmt.Errorf("the walk could not go on: %w", keys.ErrReadKeyLocked)
				}
				return nil
			}
		}, recorded: true},
		{name: "a lock that another command holds, which exits 75 with no document", setup: func(*testing.T, *joinWorld) func(string) error {
			return func(step string) error {
				if step == "join" {
					return fmt.Errorf("the walk could not go on: %w", localstate.ErrBusy)
				}
				return nil
			}
		}, recorded: true, says: "the walk could not go on"},
		{name: "a rerun of an invite whose wait ended, which stops after it records the end", setup: func(t *testing.T, w *joinWorld) func(string) error {
			if err := w.run(t, stopAt("join")); !errors.Is(err, errStopped) {
				t.Fatalf("the first run = %v, want it stopped after the join's bytes", err)
			}
			w.now = time.Unix(joinExpires+int64(waitGrace/time.Second), 0)
			return stopAt("expired")
		}, want: stopOther},
		{name: "a state that says published and holds no head", setup: func(t *testing.T, w *joinWorld) func(string) error {
			waitAtReveal(t, w)
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			s.Published = true
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			return nil
		}, want: stopOther, says: "records no head"},
		{name: "a read key whose helper answers another key at the walk", setup: func(t *testing.T, w *joinWorld) func(string) error {
			return func(step string) error {
				if step == "stood" {
					w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
					w.read.set(t, signertest.FaultEnv, "")
				}
				return nil
			}
		}, want: stopSigner},
		{name: "a read of the invite that fails before the record", setup: func(_ *testing.T, w *joinWorld) func(string) error {
			w.agent.script(serviceFails)
			return nil
		}},
	}
	examples := jsondoctest.Examples(t, deviceJoinHeading)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			stop := tc.setup(t, w)
			err := w.run(t, stop)
			if err == nil || errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the run = %v, want exit 1", err)
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the run returned %q, want the text of its cause, %q", err, tc.says)
			}
			if got := w.stopID(t); got != tc.want {
				t.Errorf("the run printed %q, want the stop %q", w.out.String(), tc.want)
			}
			printed := w.out.Len() > 0
			if printed != (tc.want != "") {
				t.Errorf("the run printed %q, want a document: %t", w.out.String(), tc.want != "")
			}
			rec, found := w.record(t)
			if want := printed || tc.recorded; found != want {
				t.Fatalf("the join record is held = %t, want %t", found, want)
			}
			if !printed {
				return
			}
			if doc := w.doc(t); doc.End != nil || len(doc.WaitingFor) != 0 || doc.Key.Label != rec.Label || (rec.Join != nil && doc.Key.Pub == "") {
				t.Errorf("the document is %s, want the record's device and key, no end and nothing waited for", w.out.String())
			}
			if tc.example > 0 {
				if want := strings.NewReplacer(joinURL, w.acct.URL, joinPin, w.acct.Pin).Replace(examples[tc.example-1]); w.out.String() != want {
					t.Errorf("the stop printed\n%s\nand example %d of cmd/tilism/JSON.md is\n%s", w.out.String(), tc.example, want)
				}
			}
		})
	}
}
