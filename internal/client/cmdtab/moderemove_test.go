package cmdtab

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

const (
	removeTenant  = "123e4567-e89b-42d3-a456-426614174000"
	removeService = "https://coordinator.example.com"
	removeKeys    = `"keys":["mac","recovery-1","recovery-2"]`
)

func runModeRemove(t *testing.T, stored machine.Stored, args []string) (code int, stdout string, after machine.Stored) {
	t.Helper()
	c := statusCall(t, stored, nil, nil)
	if _, ok := stored[machine.Owner]; ok {
		editOwnerState(t, c, func(s *keys.State) {
			s.Tenant, s.CoordinatorURL = removeTenant, removeService
			s.Keys[0].Label = "mac"
		})
	}
	var out, errOut bytes.Buffer
	env := Env{Machine: c.Machine, Admin: c.Admin, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code = Dispatch(t.Context(), Commands(), env, append([]string{"mode", "remove"}, args...))
	paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	after, err = machine.Read(paths.Mode)
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), after
}

func removeDoc(removed, stop string) string {
	return `{"v":1,"tenant":"` + removeTenant + `","service":"` + removeService + `",` + removeKeys + `,"removed":` + removed + `,"stop":` + stop + "}\n"
}

func TestModeRemoveOwnerJSONRemovesOnlyTheConfirmedAccount(t *testing.T) {
	owner := machine.Stored{machine.Owner: machine.Done}
	tests := []struct {
		name      string
		stored    machine.Stored
		args      []string
		code      int
		stdout    string
		ownerLeft bool
	}{
		{"the preview", owner, []string{"owner", "--json"}, ExitDone, removeDoc("false", "null"), true},
		{"the account's own T", owner, []string{"owner", "--json", "--confirm-tenant", removeTenant}, ExitDone, removeDoc("true", "null"), false},
		{"the T of another account", owner, []string{"owner", "--json", "--confirm-tenant", "223e4567-e89b-42d3-a456-426614174000"}, ExitFailed,
			removeDoc("false", `"other-account"`), true},
		{"an empty T for an account", owner, []string{"owner", "--json", "--confirm-tenant="}, ExitFailed, removeDoc("false", `"other-account"`), true},
		{"no owner mode", machine.Stored{machine.Agent: machine.Done}, []string{"owner", "--json", "--confirm-tenant", removeTenant}, ExitFailed,
			`{"v":1,"tenant":"","service":"","keys":[],"removed":false,"stop":"no-owner-mode"}` + "\n", false},
		{"a mode other than owner", owner, []string{"agent", "--json"}, ExitUsage, "", true},
		{"a T without --json", owner, []string{"owner", "--confirm-tenant", removeTenant}, ExitUsage, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, after := runModeRemove(t, tc.stored, tc.args)
			_, left := after[machine.Owner]
			if code != tc.code || stdout != tc.stdout || left != tc.ownerLeft {
				t.Errorf("%q = %d with stdout %q and the owner mode kept %v, want %d, %q and %v", tc.args, code, stdout, left, tc.code, tc.stdout, tc.ownerLeft)
			}
		})
	}
}

func TestModeRemoveOwnerDocumentsAreJSONMdsExamples(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism mode remove owner --json [--confirm-tenant T]`")
	want := []string{removeDoc("false", "null"), removeDoc("false", `"other-account"`)}
	if len(examples) != len(want) {
		t.Fatalf("the mode remove section holds %d json examples, want %d", len(examples), len(want))
	}
	for i := range want {
		if examples[i] != want[i] {
			t.Errorf("example %d is\n%s\nwant\n%s", i+1, examples[i], want[i])
		}
	}
}
