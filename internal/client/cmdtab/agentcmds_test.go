package cmdtab

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func TestAgentAddAndApproveRefuseBeforeTheyTouchAnything(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		terminal bool
		locked   bool
		code     int
		want     string
	}{
		{name: "no name", args: []string{"agent", "add"}, code: ExitUsage, want: "agent add takes 1 agent name"},
		{name: "2 names", args: []string{"agent", "add", "a", "b"}, code: ExitUsage, want: "agent add takes 1 agent name"},
		{name: "a name that is no agent's", args: []string{"agent", "add", "owner-login"}, terminal: true, code: ExitUsage, want: "is not an agent name"},
		{name: "no terminal", args: []string{"agent", "add", "bot"}, code: ExitUsage, want: "needs a terminal"},
		{name: "a lock held by another command", args: []string{"agent", "add", "bot"}, terminal: true, locked: true, code: ExitBusy, want: "another tilism command"},
		{name: "approve with 2 names", args: []string{"agent", "approve", "a", "b"}, code: ExitUsage, want: "agent approve takes 1 agent name"},
		{name: "approve with no terminal", args: []string{"agent", "approve", "bot"}, code: ExitUsage, want: "needs a terminal"},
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
			if tc.locked {
				holdModeLock(t, getenv)
			}
			var out, errOut bytes.Buffer
			admin := keys.New(getenv)
			admin.Terminal = tc.terminal
			env := Env{Admin: admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || out.Len() != 0 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), tc.code, tc.want)
			}
		})
	}
}

func TestAgentAddExitCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"a run that did everything", nil, ExitDone},
		{"a look after the invite", &publish.LookError{Text: "the invite for bot was sent, and the lock was met"}, ExitLook},
		{"a change that waits for more admin keys", fmt.Errorf("the code matched: %w", publish.ErrChangeWaits), ExitLook},
		{"a signed pair that is kept", fmt.Errorf("the code matched: %w", publish.ErrPairWaits), ExitLook},
		{"a key from a cancelled invite", fmt.Errorf("%w: revoke it", publish.ErrApprovedCancelled), ExitLook},
		{"a wrong code", join.ErrMismatch, ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCode(agentAddExit(tc.err), false); got != tc.want {
				t.Errorf("exit code = %d, want %d", got, tc.want)
			}
		})
	}
}
