package cmdtab

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func TestRevokeCommandsRefuseAWrongCommandLineBeforeTouchingAnyState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"agent revoke with no name", []string{"agent", "revoke"}, "agent revoke takes 1 agent name"},
		{"agent revoke with 2 names", []string{"agent", "revoke", "a", "b"}, "agent revoke takes 1 agent name"},
		{"cert revoke with no serial", []string{"cert", "revoke"}, "cert revoke takes 1 serial"},
		{"a serial of 0", []string{"cert", "revoke", "0"}, "cert revoke takes 1 serial"},
		{"a serial with a leading zero", []string{"cert", "revoke", "0012"}, "cert revoke takes 1 serial"},
		{"a serial with a sign", []string{"cert", "revoke", "+12"}, "cert revoke takes 1 serial"},
		{"a serial that is no number", []string{"cert", "revoke", "12a"}, "cert revoke takes 1 serial"},
		{"a serial over 2^64-1", []string{"cert", "revoke", "18446744073709551616"}, "cert revoke takes 1 serial"},
		{"2 serials", []string{"cert", "revoke", "1", "2"}, "cert revoke takes 1 serial"},
		{"key revoke with no label", []string{"key", "revoke"}, "key revoke takes 1 admin key label"},
		{"key revoke with 2 labels", []string{"key", "revoke", "a", "b"}, "key revoke takes 1 admin key label"},
		{"a key label with a space", []string{"key", "revoke", "my key"}, "is not one"},
		{"a key label with a newline", []string{"key", "revoke", "a\nb"}, "is not one"},
		{"a key label that starts with a dash", []string{"key", "revoke", "--", "-x"}, "is not one"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d with stderr %q, want exit %d and %q", code, errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}

func TestAgentRevokeThatMeetsABusyLockBeforeItPostsExits75(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	holdModeLock(t, getenv)
	var out, errOut bytes.Buffer
	env := Env{Admin: busyAdmin(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"agent", "revoke", "bot"})
	if code != ExitBusy || out.Len() != 0 || !strings.Contains(errOut.String(), localstate.ErrBusy.Error()) {
		t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and the lock's text", code, out.String(), errOut.String(), ExitBusy)
	}
}

func lockedReadKeyOwner(t *testing.T) func(string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "u") //nolint:usetesting // t.TempDir() can pass the limit of a unix socket's path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	state := keys.State{
		Keys:    []keys.Key{{Label: "mac", Pub: publicKeyLine(t)}},
		ReadKey: publicKeyLine(t), ReadKeyStore: "passphrase",
		Tenant: "123e4567-e89b-42d3-a456-426614174000", CoordinatorURL: "https://127.0.0.1:9",
		CoordinatorPin: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}
	if err := keys.Save(filepath.Join(dir, "tilism", "owner"), state); err != nil {
		t.Fatal(err)
	}
	return getenv
}

func TestAgentRevokeOfflineTakesTheOfflinePathAndOpensNoReadKey(t *testing.T) {
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(lockedReadKeyOwner(t)), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"agent", "revoke", "bot", "--offline"})
	if code != ExitFailed || out.Len() != 0 || !strings.Contains(errOut.String(), "can't sign a revocation without the coordination service") || strings.Contains(errOut.String(), "tilism key unlock") {
		t.Errorf("exit %d with stdout %q and stderr %q, want exit %d and the refusal of the offline path, with no word of the read key", code, out.String(), errOut.String(), ExitFailed)
	}
}

func TestAHeldRevocationExits3WithItsOwnText(t *testing.T) {
	err := lookAfterRecord(fmt.Errorf("the revocation is held here: %w", publish.ErrRecordHeld), `the agent "bot"`, "tilism publish")
	if code := exitCode(err, false); code != ExitLook || errText(err) != "the revocation is held here: "+publish.ErrRecordHeld.Error() {
		t.Errorf("exit %d with the text %q, want exit %d and the error as it was", code, errText(err), ExitLook)
	}
}

func TestAgentRevokeThatMeetsALockedReadKeyBeforeItPostsExits77(t *testing.T) {
	getenv := lockedReadKeyOwner(t)
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"agent", "revoke", "bot"})
	if code != ExitLocked || out.Len() != 0 || !strings.Contains(errOut.String(), "tilism key unlock") || strings.Contains(errOut.String(), "is posted") {
		t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout, the way to unlock and no word of a posted record", code, out.String(), errOut.String(), ExitLocked)
	}
}

func TestAgentRevokeThatFailsAfterItPostsExits3(t *testing.T) {
	wrap := func(cause error) error {
		return errors.Join(fmt.Errorf("the agent is revoked, and policy.yaml is restored: %w", cause))
	}
	wrapWaiting := func(cause error) error {
		return errors.Join(fmt.Errorf("the agent is revoked, and policy.yaml is left without it, because %w. The next step is %s: %w", publish.ErrPairWaits, publish.SavedPairNext, cause))
	}
	tests := []struct {
		name string
		err  error
		code int
		says string
	}{
		{"busy lock after the post", wrap(localstate.ErrBusy), ExitLook, `run tilism agent revoke "bot" again`},
		{"locked key after the post", wrap(keys.ErrReadKeyLocked), ExitLook, `Run tilism key unlock, and then tilism agent revoke "bot" again`},
		{"locked key after the post with a pair that waits", wrapWaiting(keys.ErrReadKeyLocked), ExitLook, "Run tilism key unlock, and then tilism publish, which sends the saved pair, or says how to drop it with tilism change cancel"},
		{"a change that waits for more admin keys after the post", fmt.Errorf("the agent is revoked, and policy.yaml is left without it: c-0123456789abcdef0123456789abcdef: %w", publish.ErrChangeWaits), ExitLook, "no policy was published"},
		{"busy lock before the post", localstate.ErrBusy, ExitBusy, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := lookAfterRecord(tc.err, `the agent "bot"`, `tilism agent revoke "bot" again, which posts the record again and publishes`)
			if code := exitCode(err, false); code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
			if tc.says != "" && (!strings.Contains(errText(err), tc.says) || !strings.Contains(errText(err), "is posted")) {
				t.Errorf("message %q lacks %q and the word posted", errText(err), tc.says)
			}
		})
	}
}

func TestKeyRevokeThatFailsAfterItPostsExits3(t *testing.T) {
	waits := fmt.Errorf("c-0123456789abcdef0123456789abcdef: %w", publish.ErrChangeWaits)
	notSaved := fmt.Errorf("%w, so the key is not marked: %w", publish.ErrMarkNotSaved, errors.New("disk full"))
	heldKey := fmt.Errorf("%w: the head is version 3", publish.ErrHeadHoldsKey)
	tests := []struct {
		name string
		err  error
		code int
		says string
	}{
		{"a change that waits", publish.AfterRecordError{Err: waits}, ExitLook, "no policy was published"},
		{"a publish that failed", publish.AfterRecordError{Err: errors.New("the head moved")}, ExitLook, "Run tilism publish, which publishes the policy without the key"},
		{"a mark that could not be saved", publish.AfterRecordError{Err: notSaved}, ExitLook, "Run tilism key revoke laptop again"},
		{"a head that still holds the key", publish.AfterRecordError{Err: heldKey}, ExitLook, "Run tilism publish, which publishes the policy without the key"},
		{"a refusal before the post", errors.New("the head policy has no admin key called \"ghost\""), 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := lookAfterRecord(tc.err, `the key "laptop"`, keyRevokeNext("laptop", tc.err))
			if code := exitCode(err, false); code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
			if tc.says != "" && (!strings.Contains(errText(err), tc.says) || !strings.Contains(errText(err), "is posted")) {
				t.Errorf("message %q lacks %q and the word posted", errText(err), tc.says)
			}
		})
	}
}
