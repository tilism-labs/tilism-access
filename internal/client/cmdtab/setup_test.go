package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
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
	const passphraseFileWord = "PASSPHRASE-FILE"
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"init without a terminal prints cli.md's text without a prefix", []string{"init"}, ExitUsage, "", machine.ErrNoTerminal.Error() + "\n"},
		{"init with an unknown flag is a usage error", []string{"init", "--bogus"}, ExitUsage, "", "tilism: unknown flag --bogus. Run tilism help init to list the flags\n"},
		{"a begin in a call that the parser refuses at exit 2 leaves no passphrase file behind",
			[]string{"init", "owner", "--begin", "--service", "https://s.example", "--pin", "p", "--console", "https://c.example", "--json", "--label", "phone", "--recovery-passphrase-file", passphraseFileWord},
			ExitUsage, "", "tilism: init owner --begin in a call takes --label, --recovery-passphrase-file and --recovery-key-out together, and a rerun takes none of them. Run tilism help init for the forms\n"},
		{"a begin in a call that the parser refuses at exit 2 leaves neither of 2 passphrase files behind",
			[]string{"init", "owner", "--begin", "--service", "https://s.example", "--pin", "p", "--console", "https://c.example", "--json", "--label", "phone", "--recovery-passphrase-file", passphraseFileWord, "--recovery-passphrase-file", passphraseFileWord},
			ExitUsage, "", "tilism: init owner --begin in a call takes --label, --recovery-passphrase-file and --recovery-key-out together, and a rerun takes none of them. Run tilism help init for the forms\n"},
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
			ctx, args := t.Context(), slices.Clone(tc.args)
			var passFiles []string
			for i, word := range args {
				if word != passphraseFileWord {
					continue
				}
				// The app passes each passphrase's file in a call, and a refusal of the run must not leave one.
				pass := filepath.Join(dir, fmt.Sprintf("passphrase-%d", len(passFiles)))
				if err := os.WriteFile(pass, []byte("a passphrase"), 0o600); err != nil {
					t.Fatal(err)
				}
				args[i], ctx = pass, signer.WithCallbacks(ctx, nil, nil)
				passFiles = append(passFiles, pass)
			}
			code := Dispatch(ctx, Commands(), env, args)
			if code != tc.code || !strings.Contains(out.String(), tc.stdout) || errOut.String() != tc.stderr {
				t.Errorf("%q = %d, stdout %q, stderr %q; want %d, stdout with %q, stderr %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.stdout, tc.stderr)
			}
			for _, pass := range passFiles {
				if _, err := os.Lstat(pass); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the passphrase file %s after the run: %v, want it removed by a refusal", filepath.Base(pass), err)
				}
			}
		})
	}
}
