package cmdtab

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const (
	breakGlassHeading = "`tilism key break-glass --pub FILE --json`"
	emergencyLine     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY6O3agneXvVUDFvK48Phw+bTMoBmoVxadjTLf+FJ20"
)

func TestKeyBreakGlassJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, breakGlassHeading)
	if len(examples) != 4 {
		t.Fatalf("the section holds %d json examples, want 4 (the published key, the wait for co-signers, the key held already and the key of another role)", len(examples))
	}
	head := &keys.Head{Version: 9, Hash: "sha256:0f8a5c3e7d1b4a6c92e0b8d4f6a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5", Threshold: 1}
	edit := []keys.StagedChange{{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit}}
	tests := []struct {
		name    string
		res     publish.AppResult
		err     error
		example string
		code    int
	}{
		{"a key that the coordination service holds", publish.AppResult{Changes: edit, Policy: head, PostedTo: []string{"web1"}}, nil, examples[0], 0},
		{"a change that waits for the other admin keys", publish.AppResult{Changes: edit, Waiting: publish.WaitCoSigners}, nil, examples[1], ExitLook},
		{"a key that the head holds as a break-glass key", publish.AppResult{}, fmt.Errorf("the head: %w", publish.ErrBreakGlassHeld), examples[2], ExitFailed},
		{"a key that the head holds as an admin key", publish.AppResult{}, fmt.Errorf("the head: %w", publish.ErrBreakGlassOtherRole), examples[3], ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := 0
			var exit *ExitError
			if err := endBreakGlass(&out, tc.res, tc.err); errors.As(err, &exit) {
				code = exit.Code
			}
			if code != tc.code || out.String() != tc.example {
				t.Errorf("the run ended with exit %d and %q, want %d and %q", code, out.String(), tc.code, tc.example)
			}
		})
	}
}

func TestKeyBreakGlassHoldsItsCommandLineBeforeTouchingAnyState(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	refused := write("restricted.pub", `command="true" `+emergencyLine+"\n")
	notKey := write("note.pub", "not a key\n")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no --json", []string{"key", "break-glass", "--pub", notKey}, "takes --json"},
		{"no --pub", []string{"key", "break-glass", "--json"}, "takes --pub FILE"},
		{"a relative path", []string{"key", "break-glass", "--json", "--pub", "emergency.pub"}, "absolute path"},
		{"--pub twice", []string{"key", "break-glass", "--json", "--pub", notKey, "--pub", notKey}, "at most once"},
		{"an argument", []string{"key", "break-glass", "emergency", "--json", "--pub", notKey}, "takes no arguments"},
		{"a file that holds no key", []string{"key", "break-glass", "--json", "--pub", notKey}, "does not hold 1 public key"},
		{"a key line that carries options", []string{"key", "break-glass", "--json", "--pub", refused}, "has options"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return filepath.Join(dir, "state")
				}
				return ""
			}
			env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}
