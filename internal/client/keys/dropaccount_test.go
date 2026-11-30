package keys

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

// initDrop runs `tilism init owner --signer-cmd CMD --read-signer-cmd CMD2 --label LABEL --pub FILE --drop-account --json` with
// no terminal. CMD and CMD2 name no program, so a drop that ran either helper fails.
func (w *world) initDrop(t *testing.T, label, pubFile string) error {
	t.Helper()
	w.admin.Terminal, w.admin.StderrTerminal = false, false
	m := machine.New(w.admin.Getenv)
	m.Out = w.out
	m.Setups[machine.Owner] = w.admin.OwnerSetup
	missing := filepath.Join(t.TempDir(), "no-such-helper")
	return m.Init(t.Context(), []string{"owner", "--signer-cmd", missing, "--read-signer-cmd", missing, "--label", label, "--pub", pubFile, "--drop-account", "--json"})
}

type keyStep struct {
	state []byte
	doc   string
}

func (w *world) withDoneAccount(t *testing.T) keyStep {
	t.Helper()
	if err := w.initAppKey(t, "mac", helperPubFile(t), "--json"); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the key step = %v, want the setup to wait for the account token", err)
	}
	step := keyStep{state: w.stateBytes(t), doc: w.out.String()}
	w.out.Reset()
	if err := recordAccount(w.paths.Owner, joinedAccount); err != nil {
		t.Fatal(err)
	}
	if err := machine.SetState(w.paths.Mode, machine.Owner, machine.Done); err != nil {
		t.Fatal(err)
	}
	return step
}

func fileStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return fi
}

func unwritten(before, after os.FileInfo) bool {
	if before == nil || after == nil {
		return before == nil && after == nil
	}
	return os.SameFile(before, after)
}

func TestInitOwnerDropAccountWaitsForANewAccountsToken(t *testing.T) {
	tests := []struct {
		name                    string
		after                   func(t *testing.T, w *world, step keyStep)
		writesState, writesMode bool
	}{
		{name: "a done account is dropped", writesState: true, writesMode: true},
		{name: "a rerun after the drop writes nothing", after: func(t *testing.T, w *world, _ keyStep) {
			if err := w.initDrop(t, "mac", helperPubFile(t)); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the first drop = %v, want the setup to wait for the account token", err)
			}
			w.out.Reset()
		}},
		{name: "a rerun after a stop between state.json and the mark finishes", writesMode: true, after: func(t *testing.T, w *world, step keyStep) {
			writeFile(t, filepath.Join(w.paths.Owner, localstate.StateFile), string(step.state))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			step := w.withDoneAccount(t)
			if tc.after != nil {
				tc.after(t, w, step)
			}
			stateFile := filepath.Join(w.paths.Owner, localstate.StateFile)
			stateBefore, modeBefore := fileStat(t, stateFile), fileStat(t, w.paths.Mode)
			if err := w.initDrop(t, "mac", helperPubFile(t)); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the drop = %v, want the setup to wait for the account token", err)
			}
			if got := w.out.String(); got != step.doc {
				t.Errorf("the drop printed\n%s\nand the key step printed\n%s", got, step.doc)
			}
			if got := w.stateBytes(t); string(got) != string(step.state) {
				t.Errorf("the drop left state.json\n%s\nand the key step left\n%s", got, step.state)
			}
			if stored, err := machine.Read(w.paths.Mode); err != nil || stored[machine.Owner] != machine.Started {
				t.Errorf("the mode file holds %v (%v), want the owner setup started", stored, err)
			}
			if wrote := !unwritten(stateBefore, fileStat(t, stateFile)); wrote != tc.writesState {
				t.Errorf("the drop wrote state.json: %t, want %t", wrote, tc.writesState)
			}
			if wrote := !unwritten(modeBefore, fileStat(t, w.paths.Mode)); wrote != tc.writesMode {
				t.Errorf("the drop wrote the mode file: %t, want %t", wrote, tc.writesMode)
			}
		})
	}
}

const removeOwner = "tilism mode remove owner"

func TestInitOwnerDropAccountRefusals(t *testing.T) {
	tests := []struct {
		name    string
		label   string
		pub     func(t *testing.T) string
		prepare func(t *testing.T, w *world)
		is      error
		says    string
	}{
		{name: "a state that stores a head", label: "mac", is: errAccountLive, prepare: func(t *testing.T, w *world) {
			w.withDoneAccount(t)
			w.setState(t, func(s *State) {
				s.Published, s.NewAccount, s.Head = true, false, &Head{Version: 1, Hash: "sha256:00", Threshold: 1}
			})
		}},
		{name: "a state whose account a join recorded", label: "mac", is: errDropJoining, prepare: func(t *testing.T, w *world) {
			w.withDoneAccount(t)
			w.setState(t, func(s *State) { s.NewAccount = false })
		}},
		{name: "a state that keeps a change", label: "mac", is: errDropKeptChange, prepare: func(t *testing.T, w *world) {
			w.withDoneAccount(t)
			writeFile(t, filepath.Join(w.paths.Owner, localstate.PendingPublishFile), "{}")
		}},
		{name: "a state that holds no owner key", label: "mac", is: errNoAccountToDrop},
		{name: "another owner key", label: "mac", is: errDropOtherKey, says: removeOwner, prepare: func(t *testing.T, w *world) { w.withDoneAccount(t) },
			pub: func(t *testing.T) string {
				file, _ := newPubFile(t)
				return file
			}},
		{name: "another label", label: "laptop", is: errDropOtherKey, says: removeOwner, prepare: func(t *testing.T, w *world) { w.withDoneAccount(t) }},
		{name: "a state with no recovery key", label: "mac", is: errAnchorNoRecoveryKey, prepare: func(t *testing.T, w *world) {
			w.withDoneAccount(t)
			w.setState(t, func(s *State) { s.Keys = s.Keys[:1] })
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			pubFile := helperPubFile
			if tc.pub != nil {
				pubFile = tc.pub
			}
			stateFile := filepath.Join(w.paths.Owner, localstate.StateFile)
			stateBefore, modeBefore := fileStat(t, stateFile), fileStat(t, w.paths.Mode)
			err := w.initDrop(t, tc.label, pubFile(t))
			if err == nil || !errors.Is(err, tc.is) || errors.Is(err, machine.ErrUsage) {
				t.Fatalf("the drop = %v, want %v, which exits 1", err, tc.is)
			}
			if !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the drop = %q, want it to say %q", err, tc.says)
			}
			if !unwritten(stateBefore, fileStat(t, stateFile)) || !unwritten(modeBefore, fileStat(t, w.paths.Mode)) {
				t.Error("a refusal wrote state.json or the mode file")
			}
			if w.out.Len() != 0 {
				t.Errorf("a refusal printed %q on stdout", w.out)
			}
		})
	}
}
