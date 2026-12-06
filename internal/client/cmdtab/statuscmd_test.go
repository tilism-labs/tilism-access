package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

func statusCall(t *testing.T, stored machine.Stored, out, errOut io.Writer) *Call {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	paths, err := localstate.Resolve(getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		if err := machine.Write(paths.Mode, stored); err != nil {
			t.Fatal(err)
		}
	}
	if _, owner := stored[machine.Owner]; owner {
		pub := publicKeyLine(t)
		if err := keys.Save(paths.Owner, keys.State{Tenant: testAccount.Tenant, CoordinatorURL: testAccount.URL, CoordinatorPin: testAccount.Pin, Keys: []keys.Key{
			{Label: "laptop", Pub: pub, Storage: "file", Kind: "file"}, {Label: "recovery-1", Pub: pub, Storage: "software", Kind: "recovery"},
			{Label: "recovery-2", Pub: pub, Storage: "software", Kind: "recovery"}}}); err != nil {
			t.Fatal(err)
		}
	}
	return &Call{Machine: machine.New(getenv), Admin: keys.New(getenv), Stdout: out, Stderr: errOut}
}

func TestStatusPrintsAnOwnersServerLinesAndExits(t *testing.T) {
	tests := []struct {
		name   string
		status publish.Status
		err    error
		code   int
		want   string
	}{
		{"a server at the expected version", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n"},
		{"a server that is behind", publish.Status{Servers: []publish.ServerLine{
			{Name: "db1", Applied: "version 2", Expected: "3", Reported: "6m ago", Pin: "first-use", Look: []string{"not reporting since 2026-11-18T22:01:05Z", "applied version 2, which is below the expected version 3"}}}}, nil, ExitLook,
			"This machine: owner\ndb1: applied version 2, expected 3, reported 6m ago, pin first-use\n  db1: not reporting since 2026-11-18T22:01:05Z\n  db1: applied version 2, which is below the expected version 3\n"},
		{"a server whose only finding is information", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts", Info: []string{`notice "network-denial-residual": "no kernel denial"`}}}}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n  web1: for information, notice \"network-denial-residual\": \"no kernel denial\"\n"},
		{"a server with a look and information", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts", Look: []string{"its grants document expired"}, Info: []string{"the residual"}}}}, nil, ExitLook,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n  web1: its grants document expired\n  web1: for information, the residual\n"},
		{"a head that lapsed, whose sentence comes before the servers and makes exit 3", publish.Status{Expired: "The policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish.", Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}}, nil, ExitLook,
			"This machine: owner\nThe policy expired at 2027-01-14T08:00:00Z. Run tilism publish --republish.\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n"},
		{"sign-ins after the servers, one that can't be read included, which need no look", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}, SignIns: exampleSignIns()}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\nSign-ins that opened console sessions, as the coordination service lists them:\n" +
				"  2027-01-15T07:40:00Z github @octocat, method 0123456789abcdef0123456789abcdef\n  2027-01-14T21:05:00Z a sign-in that this device can't read\n"},
		{"sign-ins that the service didn't list, after the servers", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}, SignInsUnlisted: "The coordination service didn't list the sign-ins: down"}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\nThe coordination service didn't list the sign-ins: down\n"},
		{"sign-in methods after the sign-ins, one that no signature added warning, which need no look", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}, SignIn: exampleSignInList()}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n" + signInMethodsHeading + "\n" +
				"  google \"owner@example.com\": added on 2027-01-10, signed by \"mac\"\n" +
				"  github \"octocat\": no signed add: the coordination service says it came with your account's sign-up\n" +
				"  passkey \"Laptop\": no device of yours signed its add\n" + signInMethodsWarning + "\n"},
		{"sign-in methods that the service didn't list, after the servers", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}, SignIn: &publish.SignInList{}}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\n" + signInMethodsUnread + "\n"},
		{"the vendor's CA signs, said after the servers and before the sign-ins", publish.Status{Servers: []publish.ServerLine{
			{Name: "web1", Applied: "version 3", Expected: "3", Reported: "12s ago", Pin: "known-hosts"}}, RoutineCA: &publish.RoutineCA{Operator: publish.CAOperatorVendor},
			SignInsUnlisted: "The coordination service didn't list the sign-ins: down"}, nil, ExitDone,
			"This machine: owner\nweb1: applied version 3, expected 3, reported 12s ago, pin known-hosts\nTilism Access signs your agents' certificates.\nThe coordination service didn't list the sign-ins: down\n"},
		{"a server of the owner's signs", publish.Status{RoutineCA: &publish.RoutineCA{Operator: publish.CAOperatorServer, Server: "db1"}}, nil, ExitDone,
			"This machine: owner\ndb1 signs your agents' certificates.\n"},
		{"a routine CA that no server runs", publish.Status{RoutineCA: &publish.RoutineCA{Operator: publish.CAOperatorUnknown}}, nil, ExitDone,
			"This machine: owner\nYour policy names a routine CA that none of your servers runs.\n"},
		{"a head with no routine CA says nothing", publish.Status{RoutineCA: &publish.RoutineCA{Operator: publish.CAOperatorNone}}, nil, ExitDone,
			"This machine: owner\n"},
		{"a HOST that is no host name", publish.Status{}, &publish.UsageError{Err: errors.New("x is not a host name")}, ExitUsage, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, &out, &errOut)
			err := statusWith(t.Context(), c, func(context.Context, *Call) (publish.Status, error) { return tc.status, tc.err })
			if code := exitCode(err, false); code != tc.code || out.String() != tc.want {
				t.Errorf("status = %d (%v), stdout %q, want %d and stdout %q", code, err, out.String(), tc.code, tc.want)
			}
		})
	}
}

func TestStatusAsksToStopAtALapsedHeadOnlyForTheDocument(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags map[string][]string
		want  bool
	}{
		{"the document", map[string][]string{"json": nil}, true},
		{"the lines", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ask := statusAsk(&Call{flags: tc.flags, Args: []string{"web1"}})
			if ask.StopAtLapse != tc.want || ask.Retired != tc.want || len(ask.Hosts) != 1 || ask.Hosts[0] != "web1" {
				t.Errorf("statusAsk = %+v, want the HOST web1, and stop at a lapse and the retired directories %v", ask, tc.want)
			}
		})
	}
}

func TestStatusPrintsTheMachineLineAndExits3OnAMismatch(t *testing.T) {
	tests := []struct {
		name   string
		stored machine.Stored
		code   int
		want   []string
	}{
		{"a machine with no mode", nil, ExitDone, []string{"This machine has no modes yet. Run tilism init to set it up."}},
		{"an agent whose section is not built", machine.Stored{machine.Agent: machine.Done}, ExitDone,
			[]string{"This machine: agent", agentSectionNotBuilt}},
		{"an owner setup that did not finish, beside an agent", machine.Stored{machine.Owner: machine.Started, machine.Agent: machine.Done}, ExitLook,
			[]string{"This machine: owner, agent", "Owner setup didn't finish. Run tilism init owner, or tilism mode remove owner.", agentSectionNotBuilt}},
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
			paths, err := localstate.Resolve(getenv, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if tc.stored != nil {
				if err := machine.Write(paths.Mode, tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			var out, errOut bytes.Buffer
			env := Env{Machine: machine.New(getenv), Admin: keys.New(getenv), Stdout: &out, Stderr: &errOut}
			code := Dispatch(t.Context(), Commands(), env, []string{"status"})
			if want := strings.Join(tc.want, "\n") + "\n"; code != tc.code || out.String() != want || errOut.Len() != 0 {
				t.Errorf("status = %d, stdout %q, stderr %q, want %d, stdout %q and no stderr", code, out.String(), errOut.String(), tc.code, want)
			}
		})
	}
}
