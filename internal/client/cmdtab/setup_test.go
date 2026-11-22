package cmdtab

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

func TestASetupThatWaitsForThePersonExitsAt3WithNothingMorePrinted(t *testing.T) {
	for _, args := range [][]string{{"init", "owner"}, {"mode", "add", "owner"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Machine: machine.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			env.Machine.Setups[machine.Owner] = func(context.Context, machine.SetupInput) error { return machine.ErrSetupWaiting }
			if code := Dispatch(t.Context(), Commands(), env, args); code != ExitLook || out.Len() != 0 || errOut.Len() != 0 {
				t.Errorf("%q = %d, stdout %q, stderr %q; want 3 and nothing printed", args, code, out.String(), errOut.String())
			}
		})
	}
}

func TestInitAndModeAnswerAtTheExitCodeOfTheirRefusal(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"init without a terminal prints cli.md's text without a prefix", []string{"init"}, ExitUsage, "", machine.ErrNoTerminal.Error() + "\n"},
		{"init with an unknown flag is a usage error", []string{"init", "--bogus"}, ExitUsage, "", "tilism: unknown flag --bogus. Run tilism help init to list the flags\n"},
		{"init with a mode whose setup is not built exits 1", []string{"init", "owner"}, ExitFailed, "", "tilism: owner setup is not built yet\n"},
		{"mode add of a word that is no mode is a usage error", []string{"mode", "add", "root"}, ExitUsage, "", "tilism: mode add needs 1 mode: owner, agent or server\n"},
		{"mode remove with no mode is a usage error", []string{"mode", "remove"}, ExitUsage, "", "tilism: mode remove needs 1 mode: owner, agent or server\n"},
		{"mode takes no arguments", []string{"mode", "extra"}, ExitUsage, "", "tilism: mode takes no arguments. Run tilism help mode to list its commands\n"},
		{"mode shows the modes", []string{"mode"}, ExitDone, "This machine has no modes yet.", ""},
		{"mode add of a mode whose setup is not built exits 1", []string{"mode", "add", "Agent"}, ExitFailed, "", "tilism: agent setup is not built yet\n"},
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
			env := Env{Machine: machine.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			code := Dispatch(t.Context(), Commands(), env, tc.args)
			if code != tc.code || !strings.Contains(out.String(), tc.stdout) || errOut.String() != tc.stderr {
				t.Errorf("%q = %d, stdout %q, stderr %q; want %d, stdout with %q, stderr %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}
