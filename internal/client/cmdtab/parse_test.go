package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func fakeTable() Table {
	ok := func(context.Context, *Call) error { return nil }
	exit := func(code int, err error) Handler {
		return func(context.Context, *Call) error { return &ExitError{Code: code, Err: err} }
	}
	return Table{
		{Name: "go", Sets: Owner, Args: "[X...]", Output: "Thing", Handler: ok, Flags: []Flag{
			{Name: "dismiss", Kind: String, Count: 2, Value: "ROLE CMD"},
			{Name: "hours", Kind: Int, Value: "N"},
			{Name: "note", Kind: String, Value: "TEXT"},
			{Name: "each", Kind: String, Value: "ID", Repeat: true},
			{Name: "all", Kind: Bool},
		}},
		{Name: "plain", Sets: Owner, Handler: ok},
		{Name: "pass", Sets: Plumbing, Raw: RawPass, Handler: ok},
		{Name: "gram", Sets: Shared, Raw: RawGrammar, Handler: ok},
		{Name: "grp one", Sets: Owner, Summary: "the first", Handler: ok},
		{Name: "grp two", Sets: Owner, Summary: "the second", Handler: ok},
		{Name: "wait3", Handler: exit(ExitLook, errors.New("2 items need a look. Run tilism pending."))},
		{Name: "wait9", Handler: exit(9, nil)},
		{Name: "tool9", ToolExit: true, Handler: exit(9, nil)},
		{Name: "boom", Handler: func(context.Context, *Call) error { return errors.New("it broke. Try again") }},
		{Name: "locked", Handler: exit(ExitFailed, fmt.Errorf("approve: %w", keys.ErrReadKeyLocked))},
	}
}

func TestParseReadsFlagsPositionalsAndRawArguments(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		want  []string
		raw   []string
		state string
		flag  string
		vals  []string
	}{
		{name: "flags may follow positionals", args: []string{"go", "a", "--note", "x", "b"}, want: []string{"a", "b"}, flag: "note", vals: []string{"x"}},
		{name: "single dash still parses", args: []string{"go", "-note", "x"}, flag: "note", vals: []string{"x"}},
		{name: "equals form", args: []string{"go", "--note=x"}, flag: "note", vals: []string{"x"}},
		{name: "a flag takes its fixed count", args: []string{"go", "--dismiss", "r", "c", "a"}, want: []string{"a"}, flag: "dismiss", vals: []string{"r", "c"}},
		{name: "a value may start with a dash", args: []string{"go", "--note", "-x"}, flag: "note", vals: []string{"-x"}},
		{name: "-- ends the flags", args: []string{"go", "--", "--all"}, want: []string{"--all"}},
		{name: "global flags may precede the command", args: []string{"--state", "d", "go"}, state: "d"},
		{name: "raw pass leaves everything alone", args: []string{"pass", "--state", "x", "--", "y"}, raw: []string{"--state", "x", "--", "y"}},
		{name: "raw grammar takes only the globals", args: []string{"gram", "owner", "--state", "d", "--recover", "agent"}, raw: []string{"owner", "--recover", "agent"}, state: "d"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := fakeTable().parse(tc.args)
			if err != nil {
				t.Fatalf("parse(%q): %v", tc.args, err)
			}
			c := p.call
			if !slices.Equal(c.Args, tc.want) || !slices.Equal(c.Raw, tc.raw) || c.State != tc.state || !slices.Equal(c.Values(tc.flag), tc.vals) {
				t.Errorf("parse(%q) = args %q raw %q state %q %s %q", tc.args, c.Args, c.Raw, c.State, tc.flag, c.Values(tc.flag))
			}
		})
	}
}

func TestParseRefusesWhatItCannotRead(t *testing.T) {
	tests := []struct {
		args []string
		want error
		says string
	}{
		{[]string{"nope"}, ErrUnknownCommand, ""},
		{[]string{"go", "--bogus"}, ErrUnknownFlag, ""},
		{[]string{"--bogus"}, ErrUnknownFlag, ""},
		{[]string{"--SECRET-INVITE-123", "init"}, ErrUnknownFlag, "unknown flag (not shown). Run tilism help to list"},
		{[]string{"plain", "--json"}, ErrUnknownFlag, ""},
		{[]string{"go", "--note"}, ErrFlagValue, "needs 1 value (TEXT), and 0 came. Write it after the flag, as in --note TEXT"},
		{[]string{"go", "--dismiss", "r"}, ErrFlagValue, "needs 2 values (ROLE CMD), and 1 came. Write them after the flag, as in --dismiss ROLE CMD"},
		{[]string{"go", "--dismiss=r"}, ErrFlagValue, "as in --dismiss ROLE CMD"},
		{[]string{"go", "--all=x"}, ErrFlagValue, "--all takes no value. Write --all alone"},
		{[]string{"go", "--hours", "x"}, ErrFlagValue, ""},
	}
	for _, tc := range tests {
		_, err := fakeTable().parse(tc.args)
		if !errors.Is(err, tc.want) || (tc.says != "" && !strings.Contains(err.Error(), tc.says)) {
			t.Errorf("parse(%q) error = %v, want %v saying %q", tc.args, err, tc.want, tc.says)
		}
	}
}

func TestParseOffersJSONOnlyWithAnOutputType(t *testing.T) {
	p, err := fakeTable().parse([]string{"go", "--json", "--hours", "3"})
	if err != nil || !p.call.Has("json") || p.call.Int("hours") != 3 {
		t.Errorf("parse of go --json = %v, json %v, hours %d", err, p.call.Has("json"), p.call.Int("hours"))
	}
}

func TestDispatchPrintsHelpAndMapsErrorsToExitCodes(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"bare tilism prints help", nil, 0, Description, ""},
		{"--help prints to stdout", []string{"plain", "--help"}, 0, "Usage: tilism plain", ""},
		{"a flag that repeats shows ... after its placeholder", []string{"go", "--help"}, 0, "--each ID...", ""},
		{"-h too", []string{"-h"}, 0, Description, ""},
		{"a noun lists its commands", []string{"grp", "-h"}, 0, "grp one", ""},
		{"a noun alone is a usage error", []string{"grp"}, ExitUsage, "", "tilism: grp needs a command"},
		{"an unknown command prints the usage on stderr", []string{"nope"}, ExitUsage, "", "Usage: tilism"},
		{"a usage error names its next step", []string{"go", "--bogus"}, ExitUsage, "", "Run tilism help go"},
		{"a handler's own code", []string{"wait3"}, ExitLook, "", "tilism: 2 items need a look. Run tilism pending."},
		{"a plain error exits 1 with the tilism prefix", []string{"boom"}, ExitFailed, "", "tilism: it broke. Try again"},
		{"a code outside 0 to 6 becomes 1", []string{"wait9"}, ExitFailed, "", ""},
		{"a locked read key is 77 whatever code wraps it", []string{"locked"}, ExitLocked, "", "tilism key unlock"},
		{"a tool's own codes pass through", []string{"tool9"}, 9, "", ""},
		{"help exit-codes", []string{"help", "exit-codes"}, 0, "expired", ""},
		{"help exit-codes lists the locked key", []string{"help", "exit-codes"}, 0, "77  this device's read key is locked", ""},
	}
	table := append(fakeTable(), Entry{Name: "help", Handler: helpHandler})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Dispatch(t.Context(), table, Env{Stdout: &out, Stderr: &errOut}, tc.args)
			if code != tc.code || !strings.Contains(out.String(), tc.stdout) || !strings.Contains(errOut.String(), tc.stderr) {
				t.Errorf("Dispatch(%q) = %d, stdout %q, stderr %q; want %d, stdout with %q, stderr with %q",
					tc.args, code, out.String(), errOut.String(), tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}
