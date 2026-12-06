package publish

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func (r *recoveryWorld) editState(t *testing.T, edit func(*keys.State)) {
	t.Helper()
	s := r.state(t)
	edit(&s)
	if err := keys.Save(r.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func (a *appRecovery) terminalPosted(t *testing.T) {
	t.Helper()
	a.answer("y", "y", "n")
	if err := a.recoverNow(t); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("the terminal's recovery = %v, want it to stop at the owner's no to the publish", err)
	}
	if s := a.state(t); len(s.RecoveryKept) != 1 || len(a.old.co.posted) != 1 || a.mode(t) != machine.Started {
		t.Fatalf("the terminal's recovery kept %v for %d posted records in mode %q, want 1 kept ID for the 1 record, started", s.RecoveryKept, len(a.old.co.posted), a.mode(t))
	}
	a.servesWhatItTook()
}

func (a *appRecovery) servesWhatItTook() {
	a.old.co.listed = slices.Clone(a.old.co.posted)
	a.stdout.Reset()
}

func (a *appRecovery) terminalPending(t *testing.T) {
	t.Helper()
	a.old.co.downPublish.Store(true)
	a.answer("y", "y", "y", "y", "y")
	err := a.recoverNow(t)
	a.old.co.downPublish.Store(false)
	if !AfterRecord(err) {
		t.Fatalf("the terminal's recovery = %v, want an error after its record was posted", err)
	}
	if waits, perr := localstate.PendingPublishExists(a.paths.Owner); perr != nil || !waits {
		t.Fatalf("a signed pair waits = %v (%v), want it kept", waits, perr)
	}
	a.servesWhatItTook()
}

func TestTheAppsRecoveryTakesOverTheTerminalsRecoveryAndPostsItsRecordOnce(t *testing.T) {
	t.Parallel()
	signertest.NeedVerifier(t)
	a := newAppRecovery(t, withoutTheMac)
	a.app.set(t, signertest.StateEnv, t.TempDir())
	a.terminalPosted(t)
	terminal := a.state(t)
	terminalRead, err := names.KeyLine(terminal.ReadKey)
	if err != nil {
		t.Fatal(err)
	}
	doc := a.dropsWait(t)
	s := a.state(t)
	app := s.Keys[0]
	switch {
	case s.RecoveryForm != keys.RecoveryFormApp || !s.ReadKeyStaged || s.SealKey != "" || s.ReadKey != lineOf(signertest.OtherPublicKey()) || s.ReadKeySigner == nil:
		t.Errorf("the state is %+v, want the app's form, with the read helper's key as the staged read key and no seal key", s)
	case app.Label != a.label || app.Pub != lineOf(signertest.PublicKey()) || !app.Staged || app.Signer.Kind != signer.KindExec:
		t.Errorf("the first key is %+v, want the app's key under %s, staged, signed for by its helper", app, a.label)
	case s.Keys[1].Label != "backup-1" || s.Keys[1].Signer.Path != a.old.backupFile:
		t.Errorf("the second key is %+v, want the recovery key with FILE as its signer", s.Keys[1])
	case len(s.Removing) != 0 || s.Require != 0:
		t.Errorf("the state marks %v and requires %d, want the terminal's marks and threshold let go of", s.Removing, s.Require)
	case !slices.Equal(s.RecoveryLost, terminal.RecoveryLost) || !slices.Equal(s.KeptIDs(), terminal.KeptIDs()):
		t.Errorf("the state records the lost keys %v and the kept IDs %v, want the terminal's %v and %v", s.RecoveryLost, s.KeptIDs(), terminal.RecoveryLost, terminal.KeptIDs())
	}
	store, ok := a.admin.Stores.(*secretstoretest.Fake)
	if !ok {
		t.Fatalf("the world's store is a %T, want the fake", a.admin.Stores)
	}
	if got, want := store.Forgotten(), ssh.FingerprintSHA256(terminalRead); !slices.Contains(got, want) {
		t.Errorf("the store forgot %v, want the terminal's read key %s among them", got, want)
	}
	a.confirm = doc.Drops.Policy
	a.stdout.Reset()
	if err := a.run(t); err != nil {
		t.Fatalf("the owner's yes to the drops = %v, want the recovery done", err)
	}
	if got := a.postedIDs(); !slices.Equal(got, terminal.KeptIDs()) || a.mode(t) != machine.Done {
		t.Errorf("the service took the records %v in mode %q, want the terminal's %v alone and done", got, a.mode(t), terminal.KeptIDs())
	}
}
