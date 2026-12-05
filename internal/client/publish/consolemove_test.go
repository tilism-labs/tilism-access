package publish

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const movedConsole = "https://console.moved.example"

func (w *world) moveConsole(t *testing.T, url string, answers ...string) (ConsoleMoved, error) {
	t.Helper()
	w.answer(answers...)
	return w.publisher().PublishConsoleMove(t.Context(), ConsoleMoveArgs{URL: url})
}

func (w *world) pendingExists(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func TestAConsoleMoveIsRefusedBeforeAnythingIsSigned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *world
		url     string
		choice  keys.RecoveryChoice
		call    func(t *testing.T, w *world) keys.CallRecoveryKey
		prepare func(t *testing.T, w *world)
		want    error
		says    string
		kept    bool
		stop    string
	}{
		{name: "a URL that is not a console_url in its 1 spelling", world: publishedBackupWorld, url: "https://Console.example.com", want: errConsoleURL},
		{name: "a state that never published", url: movedConsole, want: ErrConsoleNoHead,
			world: func(t *testing.T) *world { return newWorld(t, "", nil, passphraseBackup) }},
		{name: "a kept pair", world: failedLaterWorld, url: movedConsole, want: ErrConsolePairFirst, kept: true, stop: stopConsolePair},
		{name: "a policy.yaml with a new role", world: publishedBackupWorld, url: movedConsole, want: ErrConsoleMoveDiffers,
			prepare: func(t *testing.T, w *world) { w.writePolicy(t, changedFile) }},
		{name: "a head at admin_threshold 2", world: publishedBackupWorld, url: movedConsole, says: "needs 2 of your admin keys",
			prepare: func(t *testing.T, w *world) { w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 }) }},
		{name: "a head whose recovery key file is gone", world: publishedBackupWorld, url: movedConsole, says: "did not open", stop: stopOther,
			prepare: func(t *testing.T, w *world) {
				w.serveKeyLists(t, true, false)
				if err := os.Remove(w.backupFile); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a --recovery LABEL that is no recovery key of the head", world: publishedBackupWorld, url: movedConsole,
			choice: keys.RecoveryChoice{Label: "spare"}, want: keys.ErrNotHeadRecoveryKey, stop: stopOtherKey},
		{name: "3 passphrases that do not open the recovery key file", world: publishedBackupWorld, url: movedConsole,
			want: keys.ErrRecoveryPassphraseWrong, stop: stopNotSigned,
			prepare: func(t *testing.T, w *world) {
				w.serveKeyLists(t, true, false)
				w.admin.Passphrase = func(string) ([]byte, error) { return []byte("not the passphrase"), nil }
			}},
		{name: "a call's passphrase that does not open the recovery key file", world: publishedBackupWorld, url: movedConsole,
			want: keys.ErrCallRecoveryPassphrase, stop: stopNotSigned,
			prepare: func(t *testing.T, w *world) { w.serveKeyLists(t, true, false) },
			call: func(t *testing.T, w *world) keys.CallRecoveryKey {
				key, _ := takeCallRecoveryKey(t, w.backupFile, "not the passphrase")
				return key
			}},
		{name: "a call's recovery key file of another key", world: publishedBackupWorld, url: movedConsole,
			want: keys.ErrNotHeadRecoveryKey, stop: stopOtherKey,
			call: func(t *testing.T, _ *world) keys.CallRecoveryKey {
				file := filepath.Join(t.TempDir(), "recovery-1")
				writePhoneRecoveryFile(t, file, "another phone's recovery-1")
				key, _ := takeCallRecoveryKey(t, file, phoneRecoveryPassphrase)
				return key
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			choice := tc.choice
			if tc.call != nil {
				choice.Call = tc.call(t, w)
			}
			asked, policies := len(w.asked(t)), len(w.co.requests)
			w.out.Reset()
			w.answer("y")
			_, err := w.publisher().PublishConsoleMove(t.Context(), ConsoleMoveArgs{URL: tc.url, Recovery: choice})
			if tc.want != nil && !errors.Is(err, tc.want) || err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("the move = %v, want %v saying %q", err, tc.want, tc.says)
			}
			if tc.stop != "" && ConsoleMoveStopID(err) != tc.stop {
				t.Errorf("the app's form stops at %s, want %s", ConsoleMoveStopID(err), tc.stop)
			}
			if got := len(w.asked(t)) - asked; got != 0 || len(w.co.requests) != policies || w.pendingExists(t) != tc.kept {
				t.Errorf("the helper was asked %d times, the coordinator took %d policies and a pair is kept: %v, want none of them", got, len(w.co.requests)-policies, w.pendingExists(t))
			}
			if strings.Contains(w.out.String(), "Touch") {
				t.Errorf("the owner was told to touch the key: %q", w.out.String())
			}
		})
	}
}

func publishedBackupWorld(t *testing.T) *world {
	t.Helper()
	return publishedWorld(t, passphraseBackup)
}

func TestAConsoleMovePublishesTheNewConsoleAlone(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		down     bool
		twice    bool
		call     bool
		wantErr  error
		policies int
	}{
		{name: "a head with a recovery key", policies: 1},
		{name: "a call's recovery key file with its passphrase file", call: true, policies: 1},
		{name: "a move whose upload got no answer, sent by tilism publish", down: true, policies: 1},
		{name: "a move to the head's own console", twice: true, wantErr: ErrConsoleUnchanged},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedBackupWorld(t)
			w.serveKeyLists(t, true, false)
			if tc.twice {
				if _, err := w.moveConsole(t, movedConsole, "y"); err != nil {
					t.Fatalf("the first move: %v", err)
				}
			}
			head := w.headDoc(t)
			policies, asked, unlocked := len(w.co.requests), len(w.asked(t)), w.askpassAsked(t)
			w.out.Reset()
			w.co.downPublish.Store(tc.down)
			var choice keys.RecoveryChoice
			if tc.call {
				choice.Call, _ = takeCallRecoveryKey(t, w.backupFile, backupPassphrase)
			}
			w.answer("y")
			moved, err := w.publisher().PublishConsoleMove(t.Context(), ConsoleMoveArgs{URL: movedConsole, Recovery: choice})
			if tc.call && w.askpassAsked(t) != unlocked {
				t.Errorf("the call's move asked %d passphrases, want none", w.askpassAsked(t)-unlocked)
			}
			if tc.down {
				if err == nil || !w.pendingExists(t) {
					t.Fatalf("the move to a coordinator that is down = %v with a pair kept: %v, want an error and the pair", err, w.pendingExists(t))
				}
				w.co.downPublish.Store(false)
				signed, opened := len(w.asked(t)), w.askpassAsked(t)
				if err = w.publish(t); len(w.asked(t)) != signed || w.askpassAsked(t) != opened {
					t.Errorf("tilism publish asked the helper %d and the recovery key %d more times, want neither", len(w.asked(t))-signed, w.askpassAsked(t)-opened)
				}
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("the move = %v, want %v", err, tc.wantErr)
			}
			if got := len(w.co.requests) - policies; got != tc.policies {
				t.Fatalf("the coordinator took %d policies, want %d", got, tc.policies)
			}
			if tc.policies == 0 {
				if len(w.asked(t)) != asked || w.askpassAsked(t) != unlocked || moved.Published != nil {
					t.Errorf("a move to the same console signed or published: %v", moved.Published)
				}
				return
			}
			for _, want := range []string{"the console moves from none to \"" + movedConsole + "\"", "every passkey must be added again", `Sign with your recovery key "backup-1"?`} {
				if !strings.Contains(w.out.String(), want) {
					t.Errorf("the owner was shown %q, which does not say %q", w.out.String(), want)
				}
			}
			sent := w.co.requests[len(w.co.requests)-1].GetPolicy()
			doc := w.lastPolicy(t)
			moveless := doc
			moveless.Services.ConsoleURL = head.Services.ConsoleURL
			if same, err := policy.Unchanged(head, moveless); doc.Services.ConsoleURL != movedConsole || err != nil || !same {
				t.Errorf("the published policy moves the console to %q and differs from the head in more: %+v", doc.Services.ConsoleURL, doc)
			}
			if len(sent.GetSigs()) != 2 {
				t.Fatalf("the policy carries %d signatures, want the device's and backup-1's", len(sent.GetSigs()))
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{w.backupPub}, policydoc.Namespace, sent.GetObject(), sent.GetSigs()[1]); err != nil {
				t.Errorf("the second signature is not backup-1's: %v", err)
			}
		})
	}
}

func TestNothingTheRecoveryKeySignedLeavesTheDeviceWhenTheTouchIsRefused(t *testing.T) {
	t.Parallel()
	w := publishedBackupWorld(t)
	w.serveKeyLists(t, true, false)
	w.helper.set(t, signertest.FaultEnv, signertest.FaultDecline)
	opened := w.askpassAsked(t)
	if _, err := w.moveConsole(t, movedConsole, "y"); err == nil {
		t.Fatal("the move published with the touch refused")
	}
	if w.askpassAsked(t) == opened {
		t.Fatal("the recovery key was never opened, so the row does not reach a signature made before the touch")
	}
	for _, req := range w.co.requests {
		for _, sig := range req.GetPolicy().GetSigs() {
			if _, err := sshsig.Verify([]ssh.PublicKey{w.backupPub}, policydoc.Namespace, req.GetPolicy().GetObject(), sig); err == nil {
				t.Fatal("the coordinator took a policy that backup-1 signed, before the touch")
			}
		}
	}
}

func TestASavedPairIsAConsoleMoveOnlyWhenTheConsoleIsAllItChanges(t *testing.T) {
	t.Parallel()
	head := publishedWorld(t).headDoc(t)
	moved := head
	moved.Services.ConsoleURL = movedConsole
	alsoThreshold := moved
	alsoThreshold.AdminThreshold = 2
	tests := []struct {
		name  string
		saved policydoc.Doc
		want  policyMove
		err   error
	}{
		{"a pair that moves the console alone", moved, &ConsoleMove{URL: movedConsole}, nil},
		{"a pair that moves the console and changes the threshold", alsoThreshold, nil, ErrConsoleMoveDiffers},
		{"a pair that keeps the console", head, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := moveOf(head, tc.saved)
			if !errors.Is(err, tc.err) {
				t.Fatalf("moveOf = %v, want %v", err, tc.err)
			}
			if c, ok := got.(*ConsoleMove); (tc.want == nil) != (got == nil) || (ok && c.URL != movedConsole) {
				t.Errorf("moveOf = %#v, want %#v", got, tc.want)
			}
		})
	}
}
