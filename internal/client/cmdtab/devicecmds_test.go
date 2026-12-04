package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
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
		{"--scan-stdin in a call", true, []string{"--scan-stdin"}, "--scan-stdin is for a run that has a stdin"},
		{"--scan-file outside a call", false, []string{"--scan-file", "/app/scan"}, "--scan-file is for a call into the app"},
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
		{"a flag with no --json", false, []string{"device", "add", "desktop", "--token-out", "/app/device.token"}, "takes its flags only with --json"},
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

func TestDeviceAddWithoutATerminalOrJSONIsExit2(t *testing.T) {
	tests := []struct {
		command string
		want    string
	}{
		{"add", "a program runs tilism device add desktop --token-out FILE --json"},
		{"approve", "a program runs tilism device approve desktop --json"},
	}
	for _, tc := range tests {
		t.Run(tc.command, func(t *testing.T) {
			code, out, errOut := dispatchDevice(t, false, []string{"device", tc.command, "desktop"})
			if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out, errOut, ExitUsage, tc.want)
			}
		})
	}
}

func TestDeviceAddJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism device add LABEL --token-out FILE --json [--wait-s N] [--continue | --code-stdin | --code-file PATH | --scan-stdin | --scan-file PATH | --compare | --swap | --approve | --cancel]`")
	invite := publish.DeviceInvite{
		ID: "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", Expires: time.Date(2023, 11, 14, 22, 28, 20, 0, time.UTC),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", Version: 7, AnchorCheck: "0668b55b7b6def802a9fc267eb1304d3",
	}
	refusal := errors.New("the coordination service refused the invite because it holds 16 invites")
	unfetched := errors.New("the coordination service could not be asked for policy version 8")
	tests := []struct {
		name   string
		result publish.DeviceResult
		exit   int
		line   string
	}{
		{"an invite that waits for its join", publish.DeviceResult{Waiting: publish.DeviceWaitJoin}, ExitLook, ""},
		{"a head that moved", publish.DeviceResult{Waiting: publish.DeviceWaitHeadMoved}, ExitLook, ""},
		{"a reveal that waits for the code", publish.DeviceResult{Approver: "laptop", TriesLeft: 3, Waiting: publish.DeviceWaitCode}, ExitLook, ""},
		{"a code that differed", publish.DeviceResult{Approver: "laptop", CodeResult: publish.DeviceCodeDiffers, TriesLeft: 2, Waiting: publish.DeviceWaitCode}, ExitLook, ""},
		{"a code shown for compare and confirm", publish.DeviceResult{Approver: "laptop", TriesLeft: 3, Waiting: publish.DeviceWaitCode, Way: join.WayText, Code: "PDD2-6SCP"}, ExitLook, ""},
		{"a role swap that waits for the proof", publish.DeviceResult{Approver: "laptop", Waiting: publish.DeviceWaitProof, Way: join.WaySwap, Payload: "tlmaccess-pair:1:device-invite:3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f:laptop:code:PDD26SCP:5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c", ProofResult: publish.DeviceProofWaiting}, ExitLook, ""},
		{"a follow that a rerun can retry", publish.DeviceResult{Approver: "laptop", Waiting: publish.DeviceWaitFollow, Retry: publish.RetryService, Refusal: unfetched}, ExitLook, unfetched.Error()},
		{"an invite that is done", publish.DeviceResult{Approver: "laptop", End: publish.DeviceEndJoined}, ExitDone, ""},
		{"the 3rd code that differed", publish.DeviceResult{Approver: "laptop", CodeResult: publish.DeviceCodeDiffers, End: publish.DeviceEndMismatch}, ExitLook, ""},
		{"a first reveal of another device", publish.DeviceResult{Approver: "phone", End: publish.DeviceEndApproveElsewhere}, ExitLook, ""},
		{"an invite that was refused", publish.DeviceResult{End: publish.DeviceEndRefused, Refusal: refusal}, ExitLook, refusal.Error()},
		{"an invite that expired", publish.DeviceResult{End: publish.DeviceEndExpired}, ExitLook, ""},
		{"an invite that this device cancelled", publish.DeviceResult{End: publish.DeviceEndCancelled}, ExitLook, ""},
	}
	if len(examples) != len(tests) {
		t.Fatalf("the device add --json section holds %d json examples, want %d", len(examples), len(tests))
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Label, tc.result.Invite = "desktop", invite
			var out bytes.Buffer
			c := &Call{Args: []string{"desktop"}, Stdout: &out, flags: map[string][]string{"json": nil, "token-out": {"/app/device.token"}}}
			err := deviceAddJSONWith(t.Context(), c, func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error) { return tc.result, nil })
			if exitCode(err, false) != tc.exit || errText(err) != tc.line || out.String() != examples[i] {
				t.Errorf("device add --json returned %v and printed\n%s\nwant exit %d, the line %q and\n%s", err, out.String(), tc.exit, tc.line, examples[i])
			}
		})
	}
}

const deviceApproveHeading = "`tilism device approve LABEL --json [--wait-s N] [--invite-id ID | --request-id ID] [--continue | --code-stdin | --code-file PATH | --scan-stdin | --scan-file PATH | --compare | --swap | --approve | --cancel | --reject | --not-me]`"

func TestDeviceApproveJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, deviceApproveHeading)
	invite := publish.DeviceInvite{
		ID: "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", Expires: time.Date(2023, 11, 14, 22, 28, 20, 0, time.UTC),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", Version: 7,
		InvitedBy: &publish.Inviter{Device: "laptop", At: time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC)},
	}
	tests := []struct {
		name   string
		result publish.DeviceResult
	}{
		{"a reveal of this device that waits for the code", publish.DeviceResult{Approver: "phone", TriesLeft: 3, Waiting: publish.DeviceWaitCode}},
		{"a first reveal of another device", publish.DeviceResult{Approver: "laptop", End: publish.DeviceEndApproveElsewhere}},
	}
	if len(examples) != len(tests)+3 {
		t.Fatalf("the device approve --json section holds %d json examples, want %d of an invite and 3 of a join request", len(examples), len(tests))
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Label, tc.result.Invite = "desktop", invite
			var out bytes.Buffer
			c := &Call{Args: []string{"desktop"}, Stdout: &out, flags: map[string][]string{"json": nil}}
			err := deviceApproveJSONWith(t.Context(), c, func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error) { return tc.result, nil })
			if exitCode(err, false) != ExitLook || out.String() != examples[i] {
				t.Errorf("device approve --json returned %v and printed\n%s\nwant exit %d and\n%s", err, out.String(), ExitLook, examples[i])
			}
		})
	}
}

func TestDeviceApproveRefusesAnInviteIDInAnotherSpelling(t *testing.T) {
	t.Parallel()
	code, out, errOut := dispatchDevice(t, false, []string{"device", "approve", "desktop", "--json", "--invite-id", strings.Repeat("3F", 16)})
	if code != ExitUsage || out != "" || !strings.Contains(errOut, "--invite-id takes the id") {
		t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and the refusal of the ID", code, out, errOut, ExitUsage)
	}
}

// TestADeviceAddThatJoinedAfterARefusalPrintsTheRefusalAtExit0 shows the refusal because a join that carried another device's
// key is a sign of an attack that the owner must see.
func TestADeviceAddThatJoinedAfterARefusalPrintsTheRefusalAtExit0(t *testing.T) {
	t.Parallel()
	refusal := errors.New("the device's join does not fit the policy that this device follows")
	c := &Call{Args: []string{"desktop"}, Stdout: &bytes.Buffer{}, flags: map[string][]string{"json": nil, "token-out": {"/app/device.token"}}}
	err := deviceAddJSONWith(t.Context(), c, func(context.Context, publish.DeviceArgs) (publish.DeviceResult, error) {
		return publish.DeviceResult{Label: "desktop", End: publish.DeviceEndJoined, Refusal: refusal}, nil
	})
	if exitCode(err, false) != ExitDone || errText(err) != refusal.Error() {
		t.Errorf("device add --json returned %v, want exit %d and the line %q", err, ExitDone, refusal)
	}
}
