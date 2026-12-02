package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const exampleHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIImwHTj580KxT/7YD9GMo6Itghj+Y1f4USrpRrUcrY9F"

const hostJoinSection = "`tilism host join NAME --json [--addr ADDR]... [--wait-s N] [--code-stdin | --code-file PATH | --cancel]`"

func TestHostJoinJSONMatchesTheExampleOfJSONMd(t *testing.T) {
	t.Parallel()
	examples := jsondoctest.Examples(t, hostJoinSection)
	if len(examples) != 1 {
		t.Fatalf("the host join --json section holds %d json examples, want 1", len(examples))
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(exampleHostKey))
	if err != nil {
		t.Fatal(err)
	}
	res := publish.JoinResult{
		Server: "db2", Handle: "4F7K", AccountCheck: "X7RM-2KQ9-H4TW-8NCE", Answered: true, Waiting: publish.JoinWaitReport,
		Offer: &publish.JoinOffer{Verified: true, SuggestedName: "db2", Offer: hostanchor.Offer{
			Hostname: "db2", Addrs: []string{"10.0.0.12"}, HostPub: key, OS: "linux", Arch: "amd64", Build: "v0.2.0",
			RootLogin: hostanchor.RootAccount, InstallUser: "aarajh", DelegatePub: key,
		}},
		Gets: &publish.JoinGets{RootAccount: "tlmaccess-root", BreakGlassAccount: "aarajh", Delegation: true, HostCert: true},
	}
	var out bytes.Buffer
	c := &Call{Args: []string{"db2"}, Stdout: &out, flags: map[string][]string{"json": nil}}
	err = hostJoinJSONWith(t.Context(), c, func(context.Context, publish.JoinArgs) (publish.JoinResult, error) { return res, nil })
	if exitCode(err, false) != ExitLook || out.String() != examples[0] {
		t.Errorf("host join --json returned %v and printed\n%s\nwant exit %d and\n%s", err, out.String(), ExitLook, examples[0])
	}
}

func TestHostJoinExitsByRule10(t *testing.T) {
	t.Parallel()
	refusal := errors.New("hostjoin: no server is waiting with that code")
	tests := []struct {
		name  string
		flags map[string][]string
		res   publish.JoinResult
		exit  int
		line  string
	}{
		{"joined", map[string][]string{"json": nil}, publish.JoinResult{Server: "db2", End: publish.JoinEndJoined}, ExitDone, ""},
		{"a peek's document", map[string][]string{"json": nil, "peek": nil, "code-stdin": nil}, publish.JoinResult{Handle: "4F7K"}, ExitDone, ""},
		{"a stop", map[string][]string{"json": nil}, publish.JoinResult{Server: "db2", Stop: publish.JoinStopService, Cause: refusal}, ExitFailed, refusal.Error()},
		{"an end", map[string][]string{"json": nil}, publish.JoinResult{Server: "db2", End: "no-server", Cause: refusal}, ExitLook, refusal.Error()},
		{"a wait", map[string][]string{"json": nil}, publish.JoinResult{Server: "db2", Waiting: publish.JoinWaitAnswer}, ExitLook, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			args := []string{"db2"}
			if _, peek := tc.flags["peek"]; peek {
				args = nil
			}
			c := &Call{Args: args, Stdout: &out, flags: tc.flags}
			err := hostJoinJSONWith(t.Context(), c, func(context.Context, publish.JoinArgs) (publish.JoinResult, error) { return tc.res, nil })
			if exitCode(err, false) != tc.exit || errText(err) != tc.line || out.Len() == 0 {
				t.Errorf("host join --json returned %v and printed %q, want exit %d, the line %q and a document", err, out.String(), tc.exit, tc.line)
			}
		})
	}
}

func TestHostJoinHoldsItsCommandLineToItsForms(t *testing.T) {
	t.Parallel()
	call := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	inCall := map[string]bool{"the terminal's form in a call": true}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"the terminal's form in a call", []string{"db2", "--addr", "10.0.0.12"}, "a call into the app has none"},
		{"no NAME and no --peek", []string{"--json", "--code-stdin"}, "takes 1 server name"},
		{"a NAME that is no server name", []string{"Db2", "--json"}, "is not a server name"},
		{"a code with no --addr", []string{"db2", "--json", "--code-stdin"}, "needs at least 1 --addr"},
		{"an --addr with no code", []string{"db2", "--json", "--addr", "10.0.0.12"}, "--addr goes only with a code"},
		{"an --addr that is not an address", []string{"db2", "--json", "--code-stdin", "--addr", "10.0.0.012"}, "is not one"},
		{"an --addr twice", []string{"db2", "--json", "--code-stdin", "--addr", "10.0.0.12", "--addr", "10.0.0.12"}, "comes twice"},
		{"a code and --cancel", []string{"db2", "--json", "--code-file", "/app/code", "--cancel", "--addr", "10.0.0.12"}, "at most 1 of --code-stdin, --code-file and --cancel"},
		{"2 codes", []string{"db2", "--json", "--code-stdin", "--code-file", "/app/code", "--addr", "10.0.0.12"}, "at most 1 of --code-stdin, --code-file and --cancel"},
		{"a peek with NAME", []string{"db2", "--json", "--peek", "--code-stdin"}, "takes no NAME"},
		{"a peek with no code", []string{"--json", "--peek"}, "takes 1 of --code-stdin and --code-file"},
		{"a relative --code-file", []string{"--json", "--peek", "--code-file", "code"}, "takes an absolute path"},
		{"--wait-s 271", []string{"db2", "--json", "--wait-s", "271"}, "from 1 to 270"},
		{"a flag twice", []string{"db2", "--json", "--cancel", "--cancel"}, "--cancel comes at most once"},
		{"a flag of the JSON form in a terminal", []string{"db2", "--cancel"}, "takes only --addr in a terminal"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			ctx := t.Context()
			if inCall[tc.name] {
				ctx = call
			}
			code := Dispatch(ctx, Commands(), env, append([]string{"host", "join"}, tc.args...))
			if code != ExitUsage || out.Len() != 0 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}
