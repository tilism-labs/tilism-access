package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// unbuiltDevice keeps no baseline and signs nothing, so the recovery publish ends at its first question.
type unbuiltDevice struct{}

func (unbuiltDevice) follow(context.Context) (signer.Held, bool, error) {
	return signer.Held{}, false, nil
}

func (unbuiltDevice) ownKeys(context.Context, policydoc.Doc) (deviceKeys, error) {
	return deviceKeys{}, errAppRecoverNotBuilt
}

func (unbuiltDevice) signRecoveryPair(context.Context, []byte, []byte, [][]byte) (gate.Signed, bool, error) {
	return gate.Signed{}, false, errAppRecoverNotBuilt
}

func (unbuiltDevice) followFrom(context.Context, signer.Chain, signer.Held) error {
	return errAppRecoverNotBuilt
}

type routeFront struct{ asked int }

func (*routeFront) confirmDrops(context.Context, recoverAppDrops) (dropsAnswer, error) {
	return dropsWait, errAppRecoverNotBuilt
}

func (f *routeFront) device() deviceSigner {
	f.asked++
	return unbuiltDevice{}
}

func (*routeFront) done(recoveryDone) error { return nil }

func (*routeFront) chooseMethods(context.Context, keys.State, []*ownerv1.SignInMethod) ([]keys.ShownMethod, error) {
	return nil, nil
}

func (*routeFront) holdRecorded(keys.RecordedMethods) error { return nil }

func (*routeFront) changedPick(keys.State, []*ownerv1.SignInMethod) error { return nil }

func TestTheEngineTakesTheStepOfEachPhase(t *testing.T) {
	t.Parallel()
	hash := func(b string) string { return "sha256:" + strings.Repeat(b, 64) }
	drops := func(signed bool) *keys.RecordedDrops {
		return &keys.RecordedDrops{Version: 6, Hash: hash("1"), KeyList: hash("2"), Lines: hash("3"), Facts: hash("9"), Signed: signed}
	}
	tests := []struct {
		name      string
		devices   []string
		state     func(w *phaseWorld, s *keys.State)
		wantPhase recoveryPhase
		wantAsked int
		wantErr   error
		wantStop  string
		// builds is a step that builds drops, which needs the coordination service that this test lacks, so it ends in a stop of
		// its own.
		builds bool
		lists  bool
	}{
		{name: "the choose phase waits for a lost device", devices: []string{"mac"}, wantPhase: phaseChoose, wantAsked: 1, wantErr: machine.ErrSetupWaiting},
		{name: "a chosen phase builds the drops", devices: []string{"mac"}, wantPhase: phaseChosen, wantAsked: 1, builds: true,
			state: func(w *phaseWorld, s *keys.State) { s.RecoveryLost = []string{w.mac} }},
		{name: "a head that holds a lost device's read key without its lost admin key stops before the drops", devices: []string{"app", "mac-thief"},
			wantPhase: phaseChosen, wantAsked: 1, wantErr: errAppRecoverLostReadAlone, wantStop: stopLostReadKey,
			state: func(w *phaseWorld, s *keys.State) {
				s.RecoveryLost, s.RecoveryLostDevices = []string{w.mac}, []string{"mac"}
			}},
		{name: "built drops are read from their files", devices: []string{"mac"}, wantPhase: phaseDropsBuilt, wantAsked: 1, wantErr: fs.ErrNotExist,
			state: func(w *phaseWorld, s *keys.State) {
				s.RecoveryLost, s.Recovery = []string{w.mac}, &keys.Recovery{Drops: drops(false)}
			}},
		{name: "signed drops are read from their files", devices: []string{"mac"}, wantPhase: phaseDropsSigned, wantAsked: 1, wantErr: fs.ErrNotExist,
			state: func(w *phaseWorld, s *keys.State) {
				s.RecoveryLost, s.Recovery = []string{w.mac}, &keys.Recovery{Drops: drops(true)}
			}},
		{name: "landed drops take the recovery publish", wantPhase: phaseDropsLanded, wantAsked: 2, wantErr: errAppRecoverNotBuilt,
			state: func(_ *phaseWorld, s *keys.State) { s.RecoveryChosen = true }},
		{name: "a landed recovery publish takes the close", devices: []string{"app"}, wantPhase: phaseRecoveryLanded, wantAsked: 1, lists: true},
		{name: "the Done mark takes the close", devices: []string{"app"}, wantPhase: phaseDone, wantAsked: 1,
			state: func(_ *phaseWorld, s *keys.State) { s.Recovery = &keys.Recovery{Done: true} }},
		{name: "the Done mark at a head that lacks this device's keys stops and does not wait", devices: []string{"mac"}, wantPhase: phaseChoose,
			wantAsked: 1, wantErr: errRecoveryDoneThenRemoved, wantStop: stopNewKey, state: func(_ *phaseWorld, s *keys.State) { s.Recovery = &keys.Recovery{Done: true} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, r := newPhaseWorld(t), newRecovery(t)
			head := w.head(tc.devices...)
			s := keys.State{Tenant: r.account.Tenant, CoordinatorURL: r.account.URL, CoordinatorPin: r.account.Pin, ReadKey: w.appRead}
			if tc.state != nil {
				tc.state(w, &s)
			}
			if err := keys.Save(r.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			if got, err := phaseOf(t.Context(), s, keys.Key{Label: "app", Pub: w.app}, w.recoveryLine, recoveryView{head: head}); err != nil || got != tc.wantPhase {
				t.Fatalf("the state is in phase %d, %v, want %d", got, err, tc.wantPhase)
			}
			var out bytes.Buffer
			p := Publisher{Admin: r.admin}
			p.Admin.Out = &out
			run := appRecoverRun{paths: r.paths, acct: keys.Account{Tenant: r.account.Tenant, URL: r.account.URL, Pin: r.account.Pin},
				own: keys.AppRecoveryKeys{Admin: keys.Key{Label: "app", Pub: w.app}}, backup: w.recovery.PublicKey()}
			if tc.lists {
				run.tokens = r.backupTokens(t)
			}
			front := &routeFront{}
			err := p.recoverEngine(t.Context(), run, front, appChoice{head: head, v: w.verifier, lost: recordedLost(head.Doc(), s)})
			stopped := errors.Is(err, tc.wantErr)
			if tc.builds {
				stopped = err != nil && !errors.Is(err, errAppRecoverNotBuilt) && !errors.Is(err, machine.ErrSetupWaiting)
			}
			if !stopped || front.asked != tc.wantAsked {
				t.Errorf("the engine = %v after asking for the signer %d times, want %v after %d", err, front.asked, tc.wantErr, tc.wantAsked)
			}
			if tc.wantStop != "" {
				out.Reset()
				ended := p.endApp(r.paths, run.own.Admin, run.acct, err)
				var doc recoverAppDoc
				if jsonErr := json.Unmarshal(out.Bytes(), &doc); jsonErr != nil || doc.Stop == nil || *doc.Stop != tc.wantStop || !errors.Is(ended, tc.wantErr) {
					t.Errorf("the stop %v ended the run as %v and printed %q (%v), want exit 1 and the document of the stop %s", err, ended, out.String(), jsonErr, tc.wantStop)
				}
			}
			if errors.Is(tc.wantErr, machine.ErrSetupWaiting) && tc.wantPhase == phaseChoose {
				var doc recoverAppDoc
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !slices.Equal(doc.WaitingFor, []string{appRecoverWaitLostDevice}) || len(doc.Candidates) != 1 {
					t.Errorf("the engine printed %q (%v), want the document of the lost-device wait with 1 candidate", out.String(), err)
				}
			}
		})
	}
}

func (r *recoveryWorld) backupTokens(t *testing.T) *keys.ReadKey {
	t.Helper()
	key, err := r.admin.RecoveryKey(t.Context(), r.old.backupFile)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := r.admin.BackupTokens(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}
