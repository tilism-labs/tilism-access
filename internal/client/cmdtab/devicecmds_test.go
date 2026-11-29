package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

var deviceAddArgv = []string{"device", "add", "desktop", "--token-out", "/app/device.token", "--json"}

func dispatchDevice(t *testing.T, call bool, args []string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	ctx := t.Context()
	if call {
		ctx = signer.WithCallbacks(ctx, func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	}
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
	code = Dispatch(ctx, Commands(), env, args)
	return code, out.String(), errOut.String()
}

func TestDeviceAddRefusesTheCodeFlagOfTheOtherSetting(t *testing.T) {
	tests := []struct {
		name string
		call bool
		flag []string
		want string
	}{
		{"--code-stdin in a call", true, []string{"--code-stdin"}, "--code-stdin is for a run that has a stdin"},
		{"--code-file outside a call", false, []string{"--code-file", "/app/code"}, "--code-file is for a call into the app"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := dispatchDevice(t, tc.call, append(append([]string(nil), deviceAddArgv...), tc.flag...))
			if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out, errOut, ExitUsage, tc.want)
			}
		})
	}
}

func TestDeviceAddHoldsItsFlagsToStepOne(t *testing.T) {
	tests := []struct {
		name string
		call bool
		args []string
		want string
	}{
		{"no label", false, []string{"device", "add", "--token-out", "/app/device.token", "--json"}, "takes 1 device label"},
		{"a label that is no account name", false, []string{"device", "add", "Bad Label", "--token-out", "/app/device.token", "--json"}, "is not an account name"},
		{"no --json", false, []string{"device", "add", "desktop", "--token-out", "/app/device.token"}, "runs with --json"},
		{"no --token-out", false, []string{"device", "add", "desktop", "--json"}, "--token-out FILE is required"},
		{"a relative --token-out", false, []string{"device", "add", "desktop", "--token-out", "device.token", "--json"}, "--token-out takes an absolute path"},
		{"--wait-s 0", false, append(append([]string(nil), deviceAddArgv...), "--wait-s", "0"), "from 1 to 270"},
		{"--wait-s 271", false, append(append([]string(nil), deviceAddArgv...), "--wait-s", "271"), "from 1 to 270"},
		{"2 act flags", false, append(append([]string(nil), deviceAddArgv...), "--continue", "--cancel"), "at most 1 of"},
		{"a flag twice", false, append(append([]string(nil), deviceAddArgv...), "--cancel", "--cancel"), "--cancel comes at most once"},
		{"a relative --code-file in a call", true, append(append([]string(nil), deviceAddArgv...), "--code-file", "code"), "--code-file takes an absolute path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := dispatchDevice(t, tc.call, tc.args)
			if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out, errOut, ExitUsage, tc.want)
			}
		})
	}
}

func TestDeviceAddJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism device add LABEL --token-out FILE --json [--wait-s N] [--continue | --code-stdin | --code-file PATH | --cancel]`")
	if len(examples) != 12 {
		t.Fatalf("the device add --json section holds %d json examples, want 12", len(examples))
	}
	invite := publish.DeviceInvite{
		ID: "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", Expires: time.Date(2023, 11, 14, 22, 28, 20, 0, time.UTC),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", Version: 7, AnchorCheck: "0668b55b7b6def802a9fc267eb1304d3",
	}
	refusal := errors.New("the coordination service refused the invite because it holds 16 invites")
	tests := []struct {
		name    string
		result  publish.DeviceResult
		example int
		line    string
	}{
		{"an invite that waits for its join", publish.DeviceResult{Waiting: publish.DeviceWaitJoin}, 0, ""},
		{"an invite that the service refused", publish.DeviceResult{End: publish.DeviceEndRefused, Refusal: refusal}, 9, refusal.Error()},
		{"an invite that expired", publish.DeviceResult{End: publish.DeviceEndExpired}, 10, ""},
		{"an invite that this device cancelled", publish.DeviceResult{End: publish.DeviceEndCancelled}, 11, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Label, tc.result.Invite = "desktop", invite
			var out bytes.Buffer
			c := &Call{Args: []string{"desktop"}, Stdout: &out, flags: map[string][]string{"json": nil, "token-out": {"/app/device.token"}}}
			err := deviceAddJSONWith(t.Context(), c, func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error) { return tc.result, nil })
			var exit *ExitError
			if !errors.As(err, &exit) || exit.Code != ExitLook || errText(exit) != tc.line || out.String() != examples[tc.example] {
				t.Errorf("device add --json returned %v and printed\n%s\nwant exit %d, the line %q and\n%s", err, out.String(), ExitLook, tc.line, examples[tc.example])
			}
		})
	}
}
