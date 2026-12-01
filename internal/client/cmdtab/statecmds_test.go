package cmdtab

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

func TestStateRemoveRetiredExitsByItsForm(t *testing.T) {
	c := statusCall(t, nil, nil, nil)
	paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	gone := paths.Owner + "-retired-20261123T110800Z"
	tests := []struct {
		name string
		args []string
		code int
		says string
	}{
		{"no DIR", []string{"state", "remove-retired"}, ExitUsage, "takes the path of 1 retired state directory"},
		{"2 DIRs", []string{"state", "remove-retired", gone, gone}, ExitUsage, "takes the path of 1 retired state directory"},
		{"a flag that it has no use for", []string{"state", "remove-retired", gone, "--json"}, ExitUsage, "json"},
		{"a DIR that breaks the path rule", []string{"state", "remove-retired", "owner-retired-20261123T110800Z"}, ExitUsage, "is not absolute"},
		{"a DIR that is gone", []string{"state", "remove-retired", gone}, ExitDone, "is removed already"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			env := Env{Admin: c.Admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(t.Context(), Commands(), env, tc.args); code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.says) {
				t.Errorf("%q = %d with stdout %q and stderr %q, want %d and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.says)
			}
		})
	}
}
