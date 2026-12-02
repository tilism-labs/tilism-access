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
	tests := []stateForm{
		{"no DIR", []string{"state", "remove-retired"}, ExitUsage, "takes the path of 1 retired state directory"},
		{"2 DIRs", []string{"state", "remove-retired", gone, gone}, ExitUsage, "takes the path of 1 retired state directory"},
		{"a flag that it has no use for", []string{"state", "remove-retired", gone, "--json"}, ExitUsage, "json"},
		{"a DIR that breaks the path rule", []string{"state", "remove-retired", "owner-retired-20261123T110800Z"}, ExitUsage, "is not absolute"},
		{"a DIR that is gone", []string{"state", "remove-retired", gone}, ExitDone, "is removed already"},
	}
	runStateForms(t, c, tests)
}

func TestStateEndAccountExitsByItsForm(t *testing.T) {
	c := statusCall(t, nil, nil, nil)
	const tenant = "123e4567-e89b-42d3-a456-426614174000"
	runStateForms(t, c, []stateForm{
		{"no --confirm-tenant", []string{"state", "end-account", "--json"}, ExitUsage, "takes --confirm-tenant T"},
		{"an argument", []string{"state", "end-account", "owner", "--confirm-tenant", tenant, "--json"}, ExitUsage, "takes --confirm-tenant T"},
		{"a device with no owner state", []string{"state", "end-account", "--confirm-tenant", tenant, "--json"}, ExitDone,
			`{"v":1,"tenant":"` + tenant + `","ended":true,"removed":[],"kept":[],"agent_joined":false,"failed":[]}` + "\n"},
		{"an empty T, which confirms a state with no account", []string{"state", "end-account", "--confirm-tenant=", "--json"}, ExitDone,
			`{"v":1,"tenant":"","ended":true,"removed":[],"kept":[],"agent_joined":false,"failed":[]}` + "\n"},
	})
}

type stateForm struct {
	name string
	args []string
	code int
	says string
}

func runStateForms(t *testing.T, c *Call, tests []stateForm) {
	t.Helper()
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
