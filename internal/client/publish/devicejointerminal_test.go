package publish

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (w *joinWorld) atTerminal(t *testing.T, answers string) *bytes.Buffer {
	t.Helper()
	text, err := os.ReadFile(w.file)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(text))
	w.in.DeviceJoin, w.in.JSON, w.in.Confirmed = &machine.DeviceJoinFlags{WaitS: machine.TerminalWaitS}, false, machine.ConfirmedAccount{}
	w.in.Owner = machine.OwnerKey{SignerCmd: w.in.Owner.SignerCmd, Pub: w.in.Owner.Pub}
	w.in.TokenPrompt = true
	w.asked = 0
	w.in.Token = func() (string, error) {
		w.asked++
		return token, nil
	}
	stderr := &bytes.Buffer{}
	w.publisher.Admin.Terminal, w.publisher.Admin.In, w.publisher.Admin.Err = true, strings.NewReader(answers), stderr
	if w.publisher.Admin.Stores == nil {
		w.publisher.Admin.Stores = secretstoretest.New(t, "fake-store")
	}
	return stderr
}

func TestAnswerNoWritesNothing(t *testing.T) {
	tests := []struct {
		name     string
		terminal bool
		answers  string
		prepare  func(t *testing.T, w *joinWorld)
		want     error
		calls    []string
	}{
		{"an answer of n", true, "n\n", nil, errJoinNotConfirmed, []string{"pub", "follow", "read-token"}},
		{"no terminal to ask at", false, "y\n", nil, errJoinNoTerminal, nil},
		{"a helper that holds a recovery baseline", true, "y\n", func(t *testing.T, w *joinWorld) {
			if err := signertest.HoldRecoveryBaseline(w.stateDir, signedPolicy(t, servedChain(t, w, exampleTenant).anchor).Doc); err != nil {
				t.Fatal(err)
			}
		}, errSignerFollows, []string{"pub", "follow"}},
		{"a helper that reads another token than FILE's", true, "y\n", func(t *testing.T, w *joinWorld) {
			w.in.TokenPrompt = false
			w.admin.set(t, signertest.TokenEnv, joinTokenOtherWords)
		}, errReadTokenOther, []string{"pub", "follow", "read-token"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			w.atTerminal(t, tc.answers)
			w.publisher.Admin.Terminal = tc.terminal
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			if err := w.run(t, nil); !errors.Is(err, tc.want) {
				t.Fatalf("the join = %v, want %v", err, tc.want)
			}
			stored, err := machine.Read(w.paths.Mode)
			if err != nil || stored[machine.Owner] != "" {
				t.Errorf("the mode file holds %v (%v), want no owner mark", stored, err)
			}
			if present, _ := localstate.OwnerStatePresent(w.paths.Owner); present {
				t.Error("state.json exists after a join that was not confirmed")
			}
			if _, found := w.record(t); found {
				t.Error("a join record exists after a join that was not confirmed")
			}
			if calls := w.signerCalls(t); !slices.Equal(calls, tc.calls) {
				t.Errorf("the helper ran %v, want %v", calls, tc.calls)
			}
			if _, err := os.Stat(w.paths.Owner); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the owner state directory exists after a join that was not confirmed: %v", err)
			}
		})
	}
}

func TestTheTerminalAsksForTheTokenOnlyWhenTheHelperReadsNone(t *testing.T) {
	tests := []struct {
		name    string
		file    bool
		fault   string
		asked   int
		follows bool
	}{
		{name: "a helper that takes read-token", follows: true},
		{name: "a helper that reads no token", fault: signertest.FaultTerminalOnly, asked: 1},
		{name: "a helper that reads FILE's token", file: true, asked: 1, follows: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newJoinWorld(t, false)
			w.atTerminal(t, "y\n")
			w.in.TokenPrompt = !tc.file
			if tc.fault != "" {
				w.admin.set(t, signertest.FaultEnv, tc.fault)
			}
			start, err := w.publisher.startTerminalJoin(t.Context(), w.in, w.publisher.jsonShow)
			if err != nil {
				t.Fatal(err)
			}
			start.close()
			if w.asked != tc.asked || start.signerFollows() != tc.follows {
				t.Errorf("the run read the token %d times and the signer follows: %t, want %d times and %t", w.asked, start.signerFollows(), tc.asked, tc.follows)
			}
		})
	}
}

var pairingLine = regexp.MustCompile(`(?m)^Your pairing code is ([0-9A-Z]{4}-[0-9A-Z]{4})\. Type it on laptop to approve this device\.$`)

func terminalWorld(t *testing.T, shape ...func(w *walkWorld, head policydoc.Doc) policydoc.Doc) (w *walkWorld, stderr *bytes.Buffer, hook func(step string) error) {
	t.Helper()
	w = servedChain(t, newJoinWorld(t, false), exampleTenant)
	stderr = w.atTerminal(t, "y\n")
	w.agent.script(func(a *deviceAgent) { a.reveals = []*ownerv1.InviteReveal{revealOf("laptop", sealedNonce["laptop"])} })
	hook = func(step string) error {
		switch step {
		case "keys":
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				return err
			}
			device := policy.Device{
				Admin: policydoc.AdminKey{Key: lineOf(signertest.PublicKey()), Label: "desktop", Kind: "se"},
				Read:  policydoc.ReadKey{Key: s.ReadKey, Device: "desktop"},
			}
			head := w.withDevice(device)
			for _, f := range shape {
				head = f(w, head)
			}
			w.put(t, head)
		case "reveal":
			w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
		}
		return nil
	}
	return w, stderr, hook
}

func TestTheTerminalJoinSaysTheCodeOnceAndEndsJoined(t *testing.T) {
	w, stderr, hook := terminalWorld(t)
	if err := w.run(t, hook); err != nil {
		t.Fatalf("the join = %v, want exit 0", err)
	}
	if lines := pairingLine.FindAllString(w.out.String(), -1); len(lines) != 1 || !strings.HasSuffix(w.out.String(), "This device is joined as desktop, and its keys are in your account's policy.\n") {
		t.Errorf("the run said %q, want the pairing line once and then that the device is joined", w.out.String())
	}
	if !strings.Contains(stderr.String(), "Is that your account? [y/N] ") {
		t.Errorf("the run asked %q, want the question about the account", stderr.String())
	}
	if rec, found := w.record(t); !found || rec.End != endJoined {
		t.Errorf("the join record is %+v (found %t), want the end joined", rec, found)
	}
	if stored, _ := machine.Read(w.paths.Mode); stored[machine.Owner] != machine.Done {
		t.Errorf("the mode file holds %v, want owner done", stored)
	}
	s, err := keys.Load(w.paths.Owner)
	if err != nil || s.Keys[0].Label != "desktop" || s.ReadKey == "" || s.Head == nil || slices.ContainsFunc(s.Keys, func(k keys.Key) bool { return strings.HasPrefix(k.Label, "recovery-") }) {
		t.Errorf("the owner state holds %+v (%v), want the device's admin key and sealed read key, the head that holds them and no recovery key", s, err)
	}
}

func TestARerunOfTheTerminalJoinGoesOnFromWhereCtrlCStopped(t *testing.T) {
	tests := []struct {
		name      string
		stop      string
		approved  bool
		wantLines int
	}{
		{"after the keys are saved", "keys", false, 1},
		{"after laptop's reveal is recorded", "reveal", true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w, _, hook := terminalWorld(t)
			stopped := func(step string) error {
				if step == tc.stop {
					return errStopped
				}
				return hook(step)
			}
			if err := w.run(t, stopped); !errors.Is(err, errStopped) {
				t.Fatalf("the run that stops = %v, want its stop", err)
			}
			saved, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			w.atTerminal(t, "y\n")
			if tc.approved {
				w.agent.script(func(a *deviceAgent) { a.state = ownerv1.InviteState_INVITE_STATE_APPROVED })
			}
			if err := w.run(t, hook); err != nil {
				t.Fatalf("the rerun = %v, want exit 0", err)
			}
			if s, err := keys.Load(w.paths.Owner); err != nil || s.Keys[0].Pub != saved.Keys[0].Pub || s.ReadKey != saved.ReadKey {
				t.Errorf("the rerun's keys are %+v (%v), want the keys of the run that stopped", s, err)
			}
			if lines := pairingLine.FindAllString(w.out.String(), -1); len(lines) != tc.wantLines {
				t.Errorf("the rerun said %q, want the pairing line %d times", w.out.String(), tc.wantLines)
			}
		})
	}
}

func TestTheTerminalSaysTheCodeOnce(t *testing.T) {
	var out bytes.Buffer
	term := &deviceJoinTerminal{out: &out, errOut: &bytes.Buffer{}}
	doc := codeDocOf(keys.Key{Label: "desktop"}, joinRecordOf("laptop"), "ABCDEFGH", "")
	for range 2 {
		if err := term.show(doc, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), "Your pairing code is"); n != 1 {
		t.Errorf("the terminal said the code %d times, want once", n)
	}
}

func TestTheTerminalSaysWhenTheHelperKeepsNoBaseline(t *testing.T) {
	exec := signer.Config{Kind: signer.KindExec}
	tests := []struct {
		name  string
		start deviceJoinStart
		says  bool
	}{
		{"a helper that keeps no baseline", deviceJoinStart{keys: keys.JoinKeys{Admin: exec}}, true},
		{"a helper that follows", deviceJoinStart{keys: keys.JoinKeys{Admin: exec}, held: signer.Held{Anchor: true, Version: 7}}, false},
		{"a key that this CLI signs with", deviceJoinStart{keys: keys.JoinKeys{Admin: signer.Config{Kind: signer.KindFile}}}, false},
	}
	for _, tc := range tests {
		var out bytes.Buffer
		(&deviceJoinTerminal{out: &out}).sayNoBaseline(tc.start)
		if got := strings.Contains(out.String(), "can't sign a later publish"); got != tc.says {
			t.Errorf("%s: the terminal said %q, want it to say the sentence: %t", tc.name, out.String(), tc.says)
		}
	}
}

func joinRecordOf(device string) join.DeviceJoinRecord {
	return join.DeviceJoinRecord{Label: "desktop", Stood: true, Approver: device}
}
