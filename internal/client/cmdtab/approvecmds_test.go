package cmdtab

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/approve"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

func busyAdmin(getenv func(string) string) keys.Admin {
	a := keys.New(getenv)
	a.LockWait = 50 * time.Millisecond
	return a
}

func holdModeLock(t *testing.T, getenv func(string) string) {
	t.Helper()
	paths, err := localstate.Resolve(getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	held, err := localstate.LockMode(paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Release() })
}

func TestDenyAndPendingReadTheirArguments(t *testing.T) {
	id := "r-" + strings.Repeat("ab", 16)
	tests := []struct {
		name string
		args []string
		code int
		says string
		busy bool
	}{
		{"deny with no ID", []string{"deny"}, ExitUsage, "deny takes 1 ID", false},
		{"deny of a change reaches the keys, as change cancel does", []string{"deny", "c-" + strings.Repeat("ab", 16)}, ExitFailed, "this machine has no admin keys", false},
		{"deny of a change with a note", []string{"deny", "c-" + strings.Repeat("ab", 16), "--note", "no"}, ExitUsage, "tilism change cancel, which takes no note", false},
		{"deny with a note", []string{"deny", id, "--note", "no"}, ExitFailed, "this machine has no admin keys", false},
		{"pending with an argument", []string{"pending", id}, ExitUsage, "pending takes no arguments", false},
		{"pending", []string{"pending"}, ExitFailed, "this machine has no admin keys", false},
		{"pending --json", []string{"pending", "--json"}, ExitFailed, "this machine has no admin keys", false},
		{"pending while another command holds the lock", []string{"pending", "--json"}, ExitBusy, localstate.ErrBusy.Error(), true},
		{"pending --request with no --no-follow", []string{"pending", "--json", "--request", id}, ExitUsage, "--request ID and --no-follow together", false},
		{"pending --no-follow with no --request", []string{"pending", "--json", "--no-follow"}, ExitUsage, "--request ID and --no-follow together", false},
		{"pending --request --no-follow with no --json", []string{"pending", "--request", id, "--no-follow"}, ExitUsage, "with --json", false},
		{"pending --request of a change", []string{"pending", "--json", "--request", "c-" + strings.Repeat("ab", 16), "--no-follow"}, ExitUsage, "changes are not built yet", false},
		{"pending --request of no ID", []string{"pending", "--json", "--request", "r-ab", "--no-follow"}, ExitUsage, "a request ID is r- and 32 lower-case hex digits", false},
		{"pending --request with an argument", []string{"pending", "--json", "--request", id, "--no-follow", id}, ExitUsage, "pending takes no arguments", false},
		{"pending --request --no-follow", []string{"pending", "--json", "--request", id, "--no-follow"}, ExitFailed, "this machine has no admin keys", false},
		{"pending --request --no-follow while another command holds the lock", []string{"pending", "--json", "--request", id, "--no-follow"}, ExitBusy, localstate.ErrBusy.Error(), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			if tc.busy {
				holdModeLock(t, getenv)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: busyAdmin(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%q = %d, stderr %q, want %d and %q", tc.args, code, errOut.String(), tc.code, tc.says)
			}
			if out.Len() != 0 {
				t.Errorf("%q printed %q on stdout, and a failure prints nothing there", tc.args, out.String())
			}
		})
	}
}

func TestApproveReadsItsArgumentsAndItsYesFlag(t *testing.T) {
	id := "r-" + strings.Repeat("ab", 16)
	tests := []struct {
		name string
		args []string
		code int
		says string
	}{
		{"no ID", []string{"approve"}, ExitUsage, "approve takes 1 ID"},
		{"a change's ID", []string{"approve", "c-" + strings.Repeat("ab", 16)}, ExitUsage, "not built yet"},
		{"32 digits with no r-", []string{"approve", strings.Repeat("ab", 16)}, ExitUsage, "is not one"},
		{"a request ID of 31 digits", []string{"approve", id[:len(id)-1]}, ExitUsage, "is not one"},
		{"an ID with no terminal and no --yes", []string{"approve", id}, ExitFailed, "needs a terminal"},
		{"an ID with --yes", []string{"approve", id, "--yes"}, ExitFailed, "this machine has no admin keys"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%q = %d, stderr %q, want %d and %q", tc.args, code, errOut.String(), tc.code, tc.says)
			}
		})
	}
}

func TestApproveExitTellsADenialInTheHelperFromAFailure(t *testing.T) {
	denied := fmt.Errorf("%w: request r-%s is denied, and nothing was signed", approve.ErrDeniedInHelper, strings.Repeat("ab", 16))
	failed := fmt.Errorf("signing the certificate: %w", signer.ErrOwnerDenied)
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"an approval that the owner declined in the helper", denied, ExitDenied},
		{"the helper's answer on a path that did not send the denial", failed, ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := approveExit(tc.err)
			if got := exitCode(err, false); got != tc.code || errText(err) != tc.err.Error() {
				t.Errorf("exit code = %d with the text %q, want %d and %q", got, errText(err), tc.code, tc.err.Error())
			}
		})
	}
}
