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
		{"--change without --json", []string{"publish", "--change", "k-1"}, "--change comes only with --json"},
		{"2 --change", []string{"publish", "--json", "--change", "k-1", "--change", "k-2"}, "--change comes at most once"},
		{"an empty --change", []string{"publish", "--json", "--change", ""}, "an empty one names none"},
		{"--json with --policy-life", []string{"publish", "--json", "--policy-life", "48h"}, "--policy-life is the terminal's"},
		{"--json with --drop-refused-records", []string{"publish", "--json", "--drop-refused-records"}, "--drop-refused-records asks you to confirm"},
		{"--json with --republish and --change", []string{"publish", "--json", "--republish", "--change", "k-1"}, "--republish renews the head and publishes no staged change"},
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
