package cmdtab

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

func modeCombinations() []Set {
	var all []Set
	for m := Set(0); m < 8; m++ {
		all = append(all, m)
	}
	return all
}

func TestEveryCommandParsesOverTheModeCombinations(t *testing.T) {
	table := Commands()
	for _, modes := range modeCombinations() {
		for i := range table {
			e := &table[i]
			var out, errOut bytes.Buffer
			args := append(strings.Fields(e.Name), "--help")
			if code := Dispatch(t.Context(), table, Env{Modes: modes, Stdout: &out, Stderr: &errOut}, args); code != ExitDone {
				t.Fatalf("modes %b: %q exited %d: %s", modes, args, code, errOut.String())
			}
			if !strings.HasPrefix(out.String(), "Usage: tilism "+e.row()) {
				t.Fatalf("modes %b: help of %q starts %q", modes, e.Name, out.String())
			}
		}
	}
}

func TestHelpListsEveryVisibleCommandExactlyOnce(t *testing.T) {
	table := Commands()
	for _, modes := range modeCombinations() {
		var out bytes.Buffer
		table.writeHelp(&out, modes)
		for _, e := range table {
			rows, want := 0, 1
			if e.Hidden {
				want = 0
			}
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.HasPrefix(line, "  "+e.row()+"   ") {
					rows++
				}
			}
			if rows != want {
				t.Errorf("modes %b: help lists %q %d times, want %d", modes, e.Name, rows, want)
			}
		}
	}
}

func TestNounHelpListsOnlyVisibleCommands(t *testing.T) {
	tests := []struct {
		args   []string
		code   int
		has    []string
		hasNot []string
	}{
		{[]string{"help", "key"}, ExitDone, []string{"  key list", "  key revoke"}, []string{"key use", "key upload-handle"}},
		{[]string{"key", "--help"}, ExitDone, []string{"  key list"}, []string{"key use", "key upload-handle"}},
		{[]string{"help", "policy"}, ExitUsage, nil, []string{"policy bundle"}},
		{[]string{"help", "mode"}, ExitDone, []string{"  mode add MODE", "  mode remove MODE"}, nil},
		{[]string{"help", "host"}, ExitDone, []string{"  host add NAME", "  host push [HOST...]"}, nil},
	}
	for _, tc := range tests {
		var out, errOut bytes.Buffer
		code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, tc.args)
		got := out.String() + errOut.String()
		if code != tc.code {
			t.Errorf("%q exited %d, want %d: %s", tc.args, code, tc.code, got)
		}
		for _, s := range tc.has {
			if !strings.Contains(got, s) {
				t.Errorf("%q does not show %q:\n%s", tc.args, s, got)
			}
		}
		for _, s := range tc.hasNot {
			if strings.Contains(got, s) {
				t.Errorf("%q shows %q:\n%s", tc.args, s, got)
			}
		}
	}
}

func TestHelpLeadsWithInitWhenThereIsNoMode(t *testing.T) {
	var out bytes.Buffer
	Commands().writeHelp(&out, 0)
	_, after, _ := strings.Cut(out.String(), "Commands:\n")
	if !strings.HasPrefix(after, "  init ") {
		t.Errorf("the first command of an unset machine is not init: %q", after[:min(40, len(after))])
	}
}

func TestHelpPutsTheMachinesModesFirst(t *testing.T) {
	var out bytes.Buffer
	Commands().writeHelp(&out, Server)
	first, other, _ := strings.Cut(out.String(), "Other commands:")
	if !strings.Contains(first, "  local status") || strings.Contains(first, "  pending") || !strings.Contains(other, "  pending") {
		t.Errorf("a server's help should list local before Other commands: and pending after:\n%s", out.String())
	}
}

func TestMCPToolsAreExactlyTheFourAgentTools(t *testing.T) {
	var names, handlers []string
	for _, tool := range Commands().Tools() {
		names = append(names, tool.Name)
		handlers = append(handlers, handlerKey(t, tool.Handler))
	}
	slices.Sort(names)
	if want := []string{"access_request", "access_status", "access_test", "access_wait"}; !slices.Equal(names, want) {
		t.Fatalf("MCP tools = %q, want %q", names, want)
	}
	for _, e := range Commands() {
		if e.MCP != nil {
			handlers = append(handlers, handlerKey(t, e.Handler))
		}
	}
	slices.Sort(handlers)
	if len(slices.Compact(slices.Clone(handlers))) != len(handlers) {
		t.Errorf("a tool shares its handler with another tool or with its command: %q", handlers)
	}
}

// handlerKey names h so that 2 handlers are the same exactly when their keys are, and runs none that is real. Stubs that
// [notBuilt] made share 1 code address, so a stub, found by ".notBuilt." in its function's name, is told apart by what it
// says.
func handlerKey(t *testing.T, h Handler) string {
	t.Helper()
	addr := reflect.ValueOf(h).Pointer()
	if fn := runtime.FuncForPC(addr); fn != nil && strings.Contains(fn.Name(), ".notBuilt.") {
		return errText(h(t.Context(), &Call{}))
	}
	return fmt.Sprintf("%#x", addr)
}

func TestTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Commands() {
		if seen[e.Name] || e.Summary == "" || e.Handler == nil || e.Sets == 0 {
			t.Errorf("entry %q is a duplicate, or lacks a summary, handler or set", e.Name)
		}
		seen[e.Name] = true
		for _, f := range e.Flags {
			if _, global := lookup(nil, f.Name); global || f.Name == "json" {
				t.Errorf("%q redefines the global flag --%s", e.Name, f.Name)
			}
		}
	}
}

func TestACommandThatIsNotBuiltExitsOneAndSaysSo(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, []string{"host", "list"})
	if code != ExitFailed || errOut.String() != "tilism: host list is not built yet\n" || out.Len() != 0 {
		t.Errorf("host list = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

func TestACallIntoTheAppRunsOnlyTheCommandsMarkedForIt(t *testing.T) {
	var ran string
	handler := func(_ context.Context, c *Call) error { ran = c.Entry.Name; return nil }
	table := Table{
		{Name: "pending", Sets: Owner, InCall: true, Handler: handler},
		{Name: "scan", Sets: Owner, Handler: handler},
		{Name: "key list", Sets: Owner, InCall: true, Handler: handler},
		{Name: "key add", Sets: Owner, Args: "LABEL", Handler: handler},
		{Name: "deny", Sets: Owner, InCall: true, Handler: func(ctx context.Context, c *Call) error { return c.handOff(ctx, "scan") }},
	}
	call := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	rows := []struct {
		name string
		ctx  context.Context
		args []string
		ran  string
	}{
		{"a marked command", call, []string{"pending"}, "pending"},
		{"a command that is not marked", call, []string{"scan"}, ""},
		{"a noun alone", call, []string{"key"}, ""},
		{"the help of no command", call, []string{"--help"}, ""},
		{"another command of a noun whose other command is marked", call, []string{"key", "add", "x"}, ""},
		{"a marked command that hands off to one that is not marked", call, []string{"deny"}, ""},
		{"a command that is not marked, outside a call", t.Context(), []string{"scan"}, "scan"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			ran = ""
			var out, errOut bytes.Buffer
			code := Dispatch(r.ctx, table, Env{Machine: machine.New(func(string) string { return "" }), Stdout: &out, Stderr: &errOut}, r.args)
			refused := code == ExitUsage && strings.Contains(errOut.String(), "a call into the app runs only pending, key list")
			if ran != r.ran || refused != (r.ran == "") {
				t.Errorf("%q exited %d and ran %q, want %q: %s", r.args, code, ran, r.ran, errOut.String())
			}
		})
	}
}
