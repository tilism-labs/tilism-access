package cmdtab

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func TestPublishRefusesWhatItCannotUseBeforeItReadsTheOwnerState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		say  string
	}{
		{"an operand", []string{"publish", "policy.yaml"}, "takes no arguments"},
		{"a life that is no duration", []string{"publish", "--policy-life", "soon"}, "--policy-life takes a duration of at least 24h"},
		{"a life below the floor", []string{"publish", "--policy-life", "23h"}, "--policy-life takes a duration of at least 24h"},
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
				t.Errorf("publish %v exited %d saying %q, and the state directory was looked at: %v, want exit %d and %q", tc.args, code, errOut.String(), err, ExitUsage, tc.say)
			}
		})
	}
}
