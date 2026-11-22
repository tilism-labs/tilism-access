package cmdtab

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func TestLoginRefusesWhatNoLoginCanBeBeforeItReadsTheOwnerState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		say  string
	}{
		{"an operand", []string{"login", "web1"}, "takes no arguments"},
		{"0 hours", []string{"login", "--hours", "0"}, "a whole number of hours from 1 to 12"},
		{"13 hours", []string{"login", "--hours", "13"}, "a whole number of hours from 1 to 12"},
		{"a negative count", []string{"login", "--hours", "-1"}, "a whole number of hours from 1 to 12"},
		{"a count that wraps into 12 hours", []string{"login", "--hours", "2251799813685260"}, "a whole number of hours from 1 to 12"},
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
			code := Dispatch(t.Context(), Commands(), env, tc.args)
			if _, err := os.Stat(filepath.Join(dir, "tilism")); code != ExitUsage || !strings.Contains(errOut.String(), tc.say) || err == nil {
				t.Errorf("%v exited %d saying %q, and the state directory was looked at: %v, want exit %d and %q", tc.args, code, errOut.String(), err, ExitUsage, tc.say)
			}
		})
	}
}
