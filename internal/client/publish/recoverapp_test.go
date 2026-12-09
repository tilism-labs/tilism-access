package publish

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type appRecovery struct {
	*recoveryWorld
	app, read      *signerHelper
	pubFile        string
	label          string
	lost           []string
	confirm        string
	dropCarry      bool
	freshState     bool
	dropMethods    []string
	keepMethods    bool
	confirmMethods string
	stateFlag      string
	life           time.Duration
	tune           func(*Publisher)
	stdout         *bytes.Buffer
}

func withoutTheMac(d *policydoc.Doc) { withoutAdmin(d, "mac") }

func withTheAppsKeys(d *policydoc.Doc) {
	d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: lineOf(signertest.PublicKey()), Label: "mac-2", Kind: signer.StorageSE})...)
	d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: lineOf(signertest.OtherPublicKey()), Device: "mac-2"})...)
}

func withAnotherMac(t *testing.T) func(*policydoc.Doc) {
	mac, read := keyLineOf(t), p384LineOf(t)
	return func(d *policydoc.Doc) {
		withoutTheMac(d)
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: mac, Label: "mac", Kind: "software"})...)
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: read, Device: "mac"})...)
	}
}

func newAppRecovery(t *testing.T, edits ...func(*policydoc.Doc)) *appRecovery {
	t.Helper()
	return appRecoveryOf(t, newRecovery(t, edits...))
}

func appRecoveryOf(t *testing.T, r *recoveryWorld) *appRecovery {
	t.Helper()
	dir := t.TempDir()
	a := &appRecovery{recoveryWorld: r, app: newSignerHelper(t, filepath.Join(dir, "app")), read: newSignerHelper(t, filepath.Join(dir, "read")),
		pubFile: filepath.Join(dir, "app.pub"), label: "mac-2", lost: []string{"phone"}, stdout: &bytes.Buffer{}}
	a.app.set(t, signertest.StorageEnv, signer.StorageSE)
	a.read.set(t, signertest.FaultEnv, signertest.FaultOtherPub)
	a.writePub(t, signertest.PublicKey())
	r.admin.Out = a.stdout
	r.admin.Passphrase = func(prompt string) ([]byte, error) {
		return signer.ReadPassphrase(context.Background(), prompt, false, os.Getenv)
	}
	return a
}

func (a *appRecovery) writePub(t *testing.T, pub ssh.PublicKey) {
	t.Helper()
	if err := os.WriteFile(a.pubFile, ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (a *appRecovery) run(t *testing.T) error {
	t.Helper()
	return a.runWithKey(t, a.old.backupFile)
}

func (a *appRecovery) runWithKey(t *testing.T, key string) error {
	t.Helper()
	m := machine.New(a.admin.Getenv)
	m.Out, m.State = &bytes.Buffer{}, a.stateFlag
	p := Publisher{Admin: a.admin, Life: cmp.Or(a.life, DefaultLife), Verifier: a.old.verifier}
	if a.tune != nil {
		a.tune(&p)
	}
	m.RecoverApp = p.RecoverApp
	args := []string{"--recover", "--key", key, "--signer-cmd", strings.Join(a.app.cmd(), " "),
		"--read-signer-cmd", strings.Join(a.read.cmd(), " "), "--label", a.label, "--pub", a.pubFile,
		"--confirm-tenant", a.account.Tenant, "--confirm-url", a.account.URL, "--confirm-pin", a.account.Pin, "--json"}
	for _, label := range a.lost {
		args = append(args, "--lost", label)
	}
	if a.confirm != "" {
		args = append(args, "--confirm-drops", a.confirm)
	}
	if a.dropCarry {
		args = append(args, "--drop-carry")
	}
	if a.freshState {
		args = append(args, "--fresh-state")
	}
	for _, id := range a.dropMethods {
		args = append(args, "--drop-method", id)
	}
	if a.keepMethods {
		args = append(args, "--keep-methods")
	}
	if a.confirmMethods != "" {
		args = append(args, "--confirm-methods", a.confirmMethods)
	}
	return m.Init(t.Context(), args)
}

func (a *appRecovery) helperCalls(t *testing.T) int {
	t.Helper()
	return len((&world{helper: a.app}).helperCalls(t)) + len((&world{helper: a.read}).helperCalls(t))
}

func (a *appRecovery) wantDoc(t *testing.T, edit func(*recoverAppDoc)) string {
	t.Helper()
	doc := recoverAppDoc{
		Key:     appKeyDocOf(keys.Key{Label: a.label, Pub: lineOf(signertest.PublicKey()), Storage: signer.StorageSE}),
		Account: keys.AccountDoc{Tenant: a.account.Tenant, URL: a.account.URL, Pin: a.account.Pin},
	}
	if edit != nil {
		edit(&doc)
	}
	var out bytes.Buffer
	if err := writeRecoverAppDoc(&out, doc); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func (a *appRecovery) checkStep5(t *testing.T) {
	t.Helper()
	if got, want := a.artifacts(t), []string{localstate.FollowerFile, policyFile, localstate.StateFile}; !slices.Equal(got, want) {
		t.Errorf("the owner state directory holds %v, want %v and no file of the recovery key", got, want)
	}
	head := a.head(t)
	rendered, err := policy.Render(head)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(a.paths.Owner, policyFile)); err != nil || !bytes.Equal(got, rendered) {
		t.Errorf("policy.yaml is %q (%v), want the head rendered as %q", got, err, rendered)
	}
	s := a.state(t)
	if len(s.Keys) < 2 {
		t.Fatalf("the state holds the keys %+v, want the app's key and the recovery key first", s.Keys)
	}
	app, recovery := s.Keys[0], s.Keys[1]
	if app.Label != a.label || app.Pub != lineOf(signertest.PublicKey()) || !app.Staged || app.Signer.Kind != signer.KindExec || app.Signer.Pub != signertest.Pub() {
		t.Errorf("the first key is %+v, want the app's key under %s, staged, and signed for by its pinned helper", app, a.label)
	}
	if recovery.Label != "backup-1" || recovery.Kind != "recovery" || recovery.Signer.Kind != signer.KindFile || recovery.Signer.Path != a.old.backupFile {
		t.Errorf("the second key is %+v, want backup-1, a recovery key whose signer is FILE itself", recovery)
	}
	if s.ReadKey != lineOf(signertest.OtherPublicKey()) || !s.ReadKeyStaged || s.ReadKeySigner == nil {
		t.Errorf("the read key is %q, staged %v, with the signer %+v, want the read helper's key, staged", s.ReadKey, s.ReadKeyStaged, s.ReadKeySigner)
	}
	if s.Head == nil || s.Head.Version != head.Version || s.Tenant != a.account.Tenant {
		t.Errorf("the state is at the head %+v of tenant %s, want version %d of %s", s.Head, s.Tenant, head.Version, a.account.Tenant)
	}
	if got := a.mode(t); got != machine.Started {
		t.Errorf("the owner mode is %q, want started", got)
	}
}

func TestTheAppsRecoveryWritesTheStateOfStep5AndARerunGoesOnFromIt(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the first run = %v, want the wait at the drops", err)
	}
	a.checkStep5(t)
	waiting := a.stdout.String()
	if !strings.Contains(waiting, `"waiting_for":["drops"]`) {
		t.Errorf("the first run printed %q, want the document of the drops wait", waiting)
	}
	a.stdout.Reset()
	first, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	asked := a.old.countAsks(t)
	signed, err := signertest.Signing(a.app.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want the wait at the drops", err)
	}
	if a.stdout.String() != waiting {
		t.Errorf("the rerun printed %q, want the document of the first run, %q", a.stdout, waiting)
	}
	if got := asked(); got != 2 {
		t.Errorf("the rerun asked the recovery key's passphrase %d times, want twice, for its key check and its read tokens", got)
	}
	if again, err := signertest.Signing(a.app.logPath); err != nil || len(again) != len(signed) {
		t.Errorf("the app's helper signed %v and then %v (%v), want no second key check", signed, again, err)
	}
	if got, err := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile)); err != nil || !bytes.Equal(got, first) {
		t.Errorf("the rerun left state.json as\n%s\n(%v), want it as the first run wrote it:\n%s", got, err, first)
	}
}

func (a *appRecovery) checkStopDoc(t *testing.T, stop string, threshold uint64, declared bool) {
	t.Helper()
	stop = cmp.Or(stop, stopOther)
	line, err := os.ReadFile(a.pubFile)
	if err != nil {
		t.Fatal(err)
	}
	key := keys.Key{Label: a.label, Pub: strings.TrimSpace(string(line))}
	if declared {
		key.Storage = signer.StorageSE
	}
	want := a.wantDoc(t, func(d *recoverAppDoc) {
		d.Key, d.Stop = appKeyDocOf(key), &stop
		if threshold != 0 {
			d.Threshold = &threshold
		}
	})
	if got := a.stdout.String(); got != want {
		t.Errorf("the run printed\n%s\nwant the document of the stop %s\n%s", got, stop, want)
	}
}

func TestTheAppsRecoveryRefusesWhatItCanNotRecoverWithAndWritesNothingPastIt(t *testing.T) {
	t.Parallel()
	terminalLeft := []string{localstate.FollowerFile, "keys", keys.SealedReadKeyFile, policyFile, localstate.StateFile}
	tests := []struct {
		name      string
		edits     []func(*policydoc.Doc)
		prepare   func(t *testing.T, a *appRecovery)
		terminal  bool
		is        error
		says      string
		left      []string
		stop      string
		threshold uint64
		declared  bool
	}{
		{name: "a helper that answers another key than --pub", prepare: func(t *testing.T, a *appRecovery) { a.writePub(t, p256Key(t)) },
			is: signer.ErrPinMismatch},
		{name: "a read helper that answers the app's key", prepare: func(t *testing.T, a *appRecovery) { a.read.set(t, signertest.FaultEnv, "") },
			says: "a key has 1 role"},
		{name: "a key list of another tenant than --confirm-tenant", prepare: func(_ *testing.T, a *appRecovery) { a.account.Tenant = otherTenant },
			is: join.ErrOtherTenant, says: "is for tenant", stop: stopOtherAccount, declared: true},
		{name: "a head whose admin threshold is 2", edits: []func(*policydoc.Doc){func(d *policydoc.Doc) { d.AdminThreshold = 2 }},
			is: errAppRecoverThreshold, left: []string{localstate.FollowerFile}, stop: stopThreshold, threshold: 2, declared: true},
		{name: "the state of a recovery in the terminal that records no form", prepare: func(t *testing.T, a *appRecovery) {
			a.answer("n")
			if err := a.recoverNow(t); !errors.Is(err, errNoLostDevice) {
				t.Fatalf("the terminal's recovery = %v, want it to stop with its state written", err)
			}
			a.editState(t, func(s *keys.State) { s.RecoveryForm = "" })
		}, says: "no signer helper holds", left: terminalLeft},
		{name: "a terminal's recovery whose head holds this device's read key", prepare: func(t *testing.T, a *appRecovery) {
			a.terminalPosted(t)
			held := readKeysSlice(a.head(t))[0].Key
			a.editState(t, func(s *keys.State) { s.ReadKey = held })
		}, is: errTerminalPublished, says: "started in the terminal", left: terminalLeft, stop: stopTerminalPublished},
		{name: "a terminal's recovery with a signed pair that waits", prepare: func(t *testing.T, a *appRecovery) { a.terminalPending(t) },
			is: errTerminalPublished, says: "started in the terminal", left: terminalLeft, stop: stopTerminalPublished},
		{name: "a terminal's recovery whose read key is no longer staged", prepare: func(t *testing.T, a *appRecovery) {
			a.terminalPosted(t)
			a.editState(t, func(s *keys.State) { s.ReadKeyStaged = false })
		}, is: errTerminalPublished, says: "started in the terminal", left: terminalLeft, stop: stopTerminalPublished},
		{name: "a recovery in the terminal over the state of the app's", prepare: func(t *testing.T, a *appRecovery) {
			if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the app's recovery = %v, want it to stop with its state written", err)
			}
		}, terminal: true, says: "held by a signer helper", left: []string{localstate.FollowerFile, policyFile, localstate.StateFile}},
		{name: "another --label with no label wait before it", prepare: func(t *testing.T, a *appRecovery) {
			if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
				t.Fatalf("the first run = %v, want it to stop with its state written", err)
			}
			a.label = "mac-3"
		}, says: "already has an owner key", left: []string{localstate.FollowerFile, policyFile, localstate.StateFile}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edits := tc.edits
			if edits == nil {
				edits = []func(*policydoc.Doc){withoutTheMac}
			}
			a := newAppRecovery(t, edits...)
			if tc.prepare != nil {
				tc.prepare(t, a)
			}
			before, _ := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile))
			var err error
			if tc.terminal {
				a.answer()
				err = a.recoverNow(t)
			} else {
				a.stdout.Reset()
				err = a.run(t)
			}
			if after, _ := os.ReadFile(filepath.Join(a.paths.Owner, localstate.StateFile)); !bytes.Equal(after, before) {
				t.Errorf("state.json changed in a refused run, want it as it was")
			}
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("the run = %v, want an error that is %v and says %q", err, tc.is, tc.says)
			}
			if !tc.terminal {
				a.checkStopDoc(t, tc.stop, tc.threshold, tc.declared)
			}
			if got := a.artifacts(t); !slices.Equal(got, tc.left) {
				t.Errorf("the owner state directory holds %v, want %v", got, tc.left)
			}
			if got := a.mode(t); got != machine.Started {
				t.Errorf("the owner mode is %q, want started", got)
			}
			if n := len(a.old.co.requests); n != 1 {
				t.Errorf("the service took %d policies, want the account's first alone", n)
			}
		})
	}
}

func TestTheAppsRecoveryAsksTheRecoveryKeysPassphraseUpTo3TimesAndOnceOfAnAskpassThatFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		relative bool
	}{{"3 wrong passphrases", false}, {"3 wrong passphrases of a relative --key", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, withoutTheMac)
			var asked []string
			a.admin.Passphrase = func(prompt string) ([]byte, error) {
				asked = append(asked, prompt)
				return []byte("not the passphrase"), nil
			}
			key := a.old.backupFile
			if tc.relative {
				wd, err := os.Getwd()
				if err != nil {
					t.Fatal(err)
				}
				if key, err = filepath.Rel(wd, a.old.backupFile); err != nil || filepath.IsAbs(key) {
					t.Fatalf("a path from %s to %s that is not absolute = %q, %v", wd, a.old.backupFile, key, err)
				}
			}
			err := a.runWithKey(t, key)
			if err == nil || !strings.Contains(err.Error(), "the passphrase was wrong 3 times for the key file "+a.old.backupFile) {
				t.Errorf("the run = %v, want the refusal of 3 wrong passphrases for %s", err, a.old.backupFile)
			}
			prompt := "Enter passphrase for recovery key (" + a.old.backupFile + "): "
			again := "That passphrase does not open the recovery key.\n" + prompt
			if want := []string{prompt, again, again}; !slices.Equal(asked, want) {
				t.Errorf("the owner was asked %q, want %q", asked, want)
			}
			if got := a.artifacts(t); len(got) != 0 {
				t.Errorf("the owner state directory holds %v, want nothing", got)
			}
		})
	}
	t.Run("an askpass program that fails", func(t *testing.T) {
		t.Parallel()
		a := newAppRecovery(t, withoutTheMac)
		a.old.askpassFails(t)
		asked := a.old.countAsks(t)
		if err := a.run(t); err == nil {
			t.Error("the run went on after the askpass program failed")
		}
		if got := asked(); got != 1 {
			t.Errorf("the askpass program was asked %d times, want once", got)
		}
		if got := a.artifacts(t); len(got) != 0 {
			t.Errorf("the owner state directory holds %v, want nothing", got)
		}
	})
}

func TestTheAppsRecoveryWaitsForAnotherLabelOnceItHasAskedThePassphraseTwice(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	a.label = "phone"
	asked := a.old.countAsks(t)
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the label wait", err)
	}
	var labels []string
	for _, k := range adminKeys(a.head(t)) {
		labels = append(labels, k.Label)
	}
	want := a.wantDoc(t, func(d *recoverAppDoc) { d.LabelsTaken, d.WaitingFor = labels, []string{"label"} })
	if a.stdout.String() != want {
		t.Errorf("the run printed\n%s\nwant\n%s", a.stdout, want)
	}
	if got := asked(); got != 2 {
		t.Errorf("the recovery key's passphrase was asked %d times, want twice", got)
	}
	if got, want := a.artifacts(t), []string{localstate.FollowerFile}; !slices.Equal(got, want) {
		t.Errorf("the owner state directory holds %v, want %v", got, want)
	}
}

func TestARunOfTheAppsRecoveryThatCanNotWritePolicyYamlLeavesNoStateForTheRerun(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac)
	blocked := filepath.Join(a.paths.Owner, policyFile)
	if err := os.MkdirAll(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := a.run(t); err == nil || errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the failure to write policy.yaml", err)
	}
	if _, err := os.Stat(filepath.Join(a.paths.Owner, localstate.StateFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("state.json after the failure: %v, want none", err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the rerun = %v, want the wait at the drops", err)
	}
	a.checkStep5(t)
}

func TestStep1OfTheAppsRecoveryDecidesADoneOwnerBeforeItOpensAnything(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		edits   []func(*policydoc.Doc)
		prepare func(t *testing.T, a *appRecovery)
		is      error
	}{
		{name: "a recovery of this form that is done", edits: []func(*policydoc.Doc){withoutTheMac, withTheAppsKeys},
			prepare: func(t *testing.T, a *appRecovery) {
				a.lost = nil
				if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
					t.Fatalf("the first run = %v, want the lost-device wait of step 6", err)
				}
			}},
		{name: "an owner that init owner set up", edits: []func(*policydoc.Doc){withoutTheMac},
			prepare: func(t *testing.T, a *appRecovery) { a.savedState(t, func(*keys.State) {}) }, is: machine.ErrOwnerDone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAppRecovery(t, tc.edits...)
			tc.prepare(t, a)
			if err := machine.SetState(a.paths.Mode, machine.Owner, machine.Done); err != nil {
				t.Fatal(err)
			}
			a.stdout.Reset()
			asked, calls := a.old.countAsks(t), a.helperCalls(t)
			err := a.run(t)
			want := ""
			if tc.is == nil {
				want = a.wantDoc(t, nil)
			}
			if !errors.Is(err, tc.is) || a.stdout.String() != want {
				t.Errorf("the run = %v and printed\n%s\nwant %v and\n%s", err, a.stdout, tc.is, want)
			}
			if got := asked(); got != 0 {
				t.Errorf("the run asked the recovery key's passphrase %d times, want none", got)
			}
			if got := a.helperCalls(t); got != calls {
				t.Errorf("the helpers were called %d times in the run, want none", got-calls)
			}
		})
	}
}

func TestAppRecoveryDoneHoldsTheHeadToEveryKeyOfTheRecovery(t *testing.T) {
	t.Parallel()
	app := keys.Key{Label: "mac-2", Pub: lineOf(p256Key(t))}
	read, lost := lineOf(p256Key(t)), lineOf(p256Key(t))
	tests := []struct {
		name  string
		admin []policydoc.AdminKey
		reads []policydoc.ReadKey
		edit  func(*keys.State)
		done  bool
	}{
		{name: "the head of a done recovery", done: true},
		{name: "a head that holds the app's key under another label", admin: []policydoc.AdminKey{{Key: app.Pub, Label: "mac", Kind: "se"}}},
		{name: "a head that holds the read key as another device's", reads: []policydoc.ReadKey{{Key: read, Device: "phone"}}},
		{name: "a head that still holds a lost key", admin: []policydoc.AdminKey{{Key: app.Pub, Label: "mac-2", Kind: "se"}, {Key: lost, Label: "phone", Kind: "device"}},
			edit: func(s *keys.State) { s.RecoveryLost = []string{lost} }},
		{name: "a record that holds a recovery publish", edit: func(s *keys.State) { s.Recovery = &keys.Recovery{Publish: &keys.RecordedPublish{}} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			admin, reads := tc.admin, tc.reads
			if admin == nil {
				admin = []policydoc.AdminKey{{Key: app.Pub, Label: "mac-2", Kind: "se"}}
			}
			if reads == nil {
				reads = []policydoc.ReadKey{{Key: read, Device: "mac-2"}}
			}
			s := keys.State{ReadKey: read}
			if tc.edit != nil {
				tc.edit(&s)
			}
			head := policydoc.Doc{AdminKeys: policydoc.NewList(admin...), ReadKeys: policydoc.NewList(reads...)}
			if got := appRecoveryDone(s, app, head); got != tc.done {
				t.Errorf("appRecoveryDone = %v, want %v", got, tc.done)
			}
		})
	}
}

func TestARerunWithTheSameLostFlagsIsNotRefusedWhereAThiefTookTheDevicesLabel(t *testing.T) {
	t.Parallel()
	recovery, mac, thief := lineOf(p256Key(t)), lineOf(p256Key(t)), lineOf(p256Key(t))
	head := policydoc.Doc{AdminKeys: policydoc.NewList(
		policydoc.AdminKey{Key: recovery, Label: "backup", Kind: policydoc.KindRecovery},
		policydoc.AdminKey{Key: thief, Label: "mac", Kind: "software"},
	)}
	s := keys.State{RecoveryLost: []string{mac}, RecoveryLostDevices: []string{"mac"}}
	tests := []struct {
		name  string
		named []string
		is    error
	}{
		{name: "the --lost of the recorded device", named: []string{"mac"}},
		{name: "a --lost of another device", named: []string{"phone"}, is: errAppRecoverNotRecorded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if lost, waiting, err := appLost(head, recovery, s, tc.named); !errors.Is(err, tc.is) || len(lost) != 0 || len(waiting) != 0 {
				t.Errorf("appLost = %v, %v, %v, want no keys and %v", lost, waiting, err, tc.is)
			}
		})
	}
}

func TestStep6OfTheAppsRecoveryChoosesOnlyFromTheHeadThatTheRunFollowed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		twoMacs  bool
		first    []string
		between  func(t *testing.T, a *appRecovery)
		lost     []string
		is       error
		wait     string
		stop     string
		recorded []string
	}{
		{name: "a --lost that names an admin key with no read key", lost: []string{"backup-2"}, is: errAppRecoverNotCandidate, stop: stopChoiceStale},
		{name: "no --lost and no recorded choice", twoMacs: true, is: machine.ErrSetupWaiting, wait: appRecoverWaitLostDevice},
		{name: "a --lost of another device than the recorded choice", twoMacs: true, first: []string{"mac"}, lost: []string{"phone"},
			is: errAppRecoverNotRecorded, stop: stopOther, recorded: []string{"mac"}},
		{name: "a head that gives the label to another admin key after the first run", first: []string{"phone"}, lost: []string{"phone"},
			between: phoneTakesTheLabel, is: machine.ErrSetupWaiting, wait: appRecoverWaitLabel, recorded: []string{"phone"}},
		{name: "another --label after the label wait of step 6", first: []string{"phone"}, lost: []string{"phone"},
			between: anotherLabelAfterTheWait(phoneTakesTheLabel), is: machine.ErrSetupWaiting, wait: appRecoverWaitDrops, recorded: []string{"phone"}},
		{name: "another --label after a head that gives the label to a key that the state holds", first: []string{"phone"},
			between: anotherLabelAfterTheWait(phoneTakesTheLabelForItsKey), is: machine.ErrSetupWaiting, wait: appRecoverWaitDrops, recorded: []string{"mac-2"}},
		{name: "a recorded choice in a state whose owner mode is not started", first: []string{"phone"},
			between: func(t *testing.T, a *appRecovery) {
				if err := os.Remove(a.paths.Mode); err != nil {
					t.Fatal(err)
				}
			}, is: machine.ErrSetupWaiting, wait: appRecoverWaitLostDevice},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			edit := withoutTheMac
			if tc.twoMacs {
				edit = withAnotherMac(t)
			}
			a := newAppRecovery(t, edit)
			if tc.first != nil {
				a.lost = tc.first
				if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
					t.Fatalf("the first run = %v, want the wait at the drops", err)
				}
				if tc.between != nil {
					tc.between(t, a)
				}
			}
			a.lost = tc.lost
			a.stdout.Reset()
			if err := a.run(t); !errors.Is(err, tc.is) {
				t.Fatalf("the run = %v, want %v", err, tc.is)
			}
			head, reads := adminKeys(a.head(t)), readKeysSlice(a.head(t))
			candidates := func(d *recoverAppDoc) {
				for _, k := range head {
					if k.Label == "mac" || k.Label == "phone" {
						i := slices.IndexFunc(reads, func(r policydoc.ReadKey) bool { return r.Device == k.Label })
						d.Candidates = append(d.Candidates, recoverAppCandidate{Label: k.Label, Fingerprint: fingerprintOf(k.Key), Kind: k.Kind,
							ReadFingerprint: fingerprintOf(reads[i].Key), Signers: []string{}})
					}
				}
			}
			want := ""
			switch {
			case tc.stop == stopChoiceStale:
				want = a.wantDoc(t, func(d *recoverAppDoc) { candidates(d); d.Stop = &tc.stop })
			case tc.stop != "":
				want = a.wantDoc(t, func(d *recoverAppDoc) { d.Stop = &tc.stop })
			}
			switch tc.wait {
			case appRecoverWaitLostDevice:
				want = a.wantDoc(t, func(d *recoverAppDoc) {
					candidates(d)
					d.WaitingFor = []string{tc.wait}
				})
			case appRecoverWaitLabel:
				want = a.wantDoc(t, func(d *recoverAppDoc) {
					for _, k := range head {
						d.LabelsTaken = append(d.LabelsTaken, k.Label)
					}
					d.WaitingFor = []string{tc.wait}
				})
			}
			if tc.wait == appRecoverWaitDrops {
				want = a.stdout.String()
				if !strings.Contains(want, `"waiting_for":["drops"]`) {
					t.Errorf("the run printed %q, want the document of the drops wait", want)
				}
			}
			if a.stdout.String() != want {
				t.Errorf("the run printed\n%s\nwant\n%s", a.stdout, want)
			}
			s := a.state(t)
			var recorded []string
			for _, k := range head {
				if s.IsRecoveryLost(k.Key) {
					recorded = append(recorded, k.Label)
				}
			}
			if !slices.Equal(recorded, tc.recorded) || len(s.RecoveryLost) != len(tc.recorded) {
				t.Errorf("the state records %d keys as lost, those of %v in the head, want those of %v", len(s.RecoveryLost), recorded, tc.recorded)
			}
			if _, ok := s.AppKey(a.label, signertest.PublicKey()); !ok {
				t.Errorf("the state holds the keys %+v, want the app's key under the run's --label %s", s.Keys, a.label)
			}
		})
	}
}

func phoneTakesTheLabel(t *testing.T, a *appRecovery) {
	t.Helper()
	line := keyLineOf(t)
	a.old.phonePublishes(t, func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: line, Label: a.label, Kind: "software"})...)
	})
}

func phoneTakesTheLabelForItsKey(t *testing.T, a *appRecovery) {
	t.Helper()
	a.old.phonePublishes(t, func(d *policydoc.Doc) {
		admin, read := adminKeys(*d), readKeysSlice(*d)
		for i := range admin {
			if admin[i].Label == "phone" {
				admin[i].Label = a.label
			}
		}
		for i := range read {
			if read[i].Device == "phone" {
				read[i].Device = a.label
			}
		}
		d.AdminKeys, d.ReadKeys = policydoc.NewList(admin...), policydoc.NewList(read...)
	})
}

func anotherLabelAfterTheWait(take func(*testing.T, *appRecovery)) func(*testing.T, *appRecovery) {
	return func(t *testing.T, a *appRecovery) {
		t.Helper()
		take(t, a)
		if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
			t.Fatalf("the run after the head took the label = %v, want the label wait", err)
		}
		a.label = "mac-3"
	}
}

func TestTheAppsRecoveryPinsOnlyWhatTheKeysThatStayVouchForAndPrintsNoSentence(t *testing.T) {
	t.Parallel()
	h := newHostRecovery(t, "web1", "web2")
	h.old.phonePublishes(t, withoutTheMac)
	h.serve(t, "web1", h.backup, h.old.phone)
	h.serve(t, "web2", h.backup, h.backup)
	a := appRecoveryOf(t, h.recoveryWorld)
	if err := a.run(t); !errors.Is(err, machine.ErrSetupWaiting) {
		t.Fatalf("the run = %v, want the wait at the drops", err)
	}
	if got, want := h.pinned(t), []string{"web2"}; !slices.Equal(got, want) {
		t.Errorf("hosts.json holds %v, want %v", got, want)
	}
	doc := strings.Replace(a.stdout.String(), `"not_revouched":["web1","web2"]`, "", 1)
	if strings.Contains(doc, "web") || strings.Contains(h.out.String(), "web") {
		t.Errorf("the run printed %q on stdout and %q on stderr, want the hosts in not_revouched alone and no sentence about them", a.stdout, h.out)
	}
}
