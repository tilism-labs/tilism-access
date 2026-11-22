package cmdtab

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func TestHostRemoveRefusesAWrongCommandLineBeforeTouchingAnyState(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no name", []string{"host", "remove"}, "host remove takes 1 server name"},
		{"2 names", []string{"host", "remove", "a", "b"}, "host remove takes 1 server name"},
		{"a name that is no host name", []string{"host", "remove", "Web 1"}, "is not a host name"},
		{"--yes, which no flag of host remove answers", []string{"host", "remove", "web1", "--yes"}, "unknown flag"},
		{"--force with a name that is no host name", []string{"host", "remove", "*", "--force"}, "is not a host name"},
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
			env := Env{Admin: keys.New(getenv), Stdin: strings.NewReader("y\n"), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}
