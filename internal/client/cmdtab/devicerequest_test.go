package cmdtab

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

func TestDeviceApproveRequestJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, deviceApproveHeading)
	if len(examples) != 5 {
		t.Fatalf("the device approve section holds %d json examples, want 2 of an invite and 3 of a join request", len(examples))
	}
	id, email := "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f", "ada@example.com"
	request := publish.PendingRequest{
		RequestID: id, Label: "phone", Kind: "se", TS: time.Date(2023, 11, 14, 22, 13, 40, 0, time.UTC),
		Version: 7, Head: "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", OwnHead: true,
		Identity: publish.PendingIdentity{MethodID: "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a", Method: "apple", Email: &email},
	}
	payload, err := agentdoc.Payload(agentdoc.FlowDeviceSignin, id, "", agentdoc.KindConfirm, "1FVDK9QF", nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		result publish.RequestResult
		exit   int
	}{
		{"a revealed request that waits for the code", publish.RequestResult{TriesLeft: 3, Waiting: publish.DeviceWaitCode}, ExitLook},
		{"a match that published the device", publish.RequestResult{End: publish.DeviceEndJoined, Confirm: &join.Confirmation{Text: "1FVD-K9QF", Payload: payload}}, ExitDone},
		{"an I didn't do this that blocked the identity", publish.RequestResult{End: publish.RequestEndBlocked}, ExitLook},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Label, tc.result.Request = "phone", request
			var out bytes.Buffer
			c := &Call{Args: []string{"phone"}, Stdout: &out, flags: map[string][]string{"json": nil, "request-id": {id}}}
			err := requestApproveJSONWith(t.Context(), c, func(context.Context, publish.RequestArgs) (publish.RequestResult, error) { return tc.result, nil })
			if exitCode(err, false) != tc.exit || out.String() != examples[2+i] {
				t.Errorf("device approve --request-id --json returned %v and printed\n%s\nwant exit %d and\n%s", err, out.String(), tc.exit, examples[2+i])
			}
		})
	}
}

func TestDeviceApproveHandsTheRunTheOwnersNoThatItWasGiven(t *testing.T) {
	t.Parallel()
	var got publish.RequestArgs
	c := &Call{Args: []string{"phone"}, Stdout: &bytes.Buffer{}, flags: map[string][]string{"json": nil, "request-id": {strings.Repeat("2f", 16)}, "not-me": nil}}
	_ = requestApproveJSONWith(t.Context(), c, func(_ context.Context, args publish.RequestArgs) (publish.RequestResult, error) {
		got = args
		return publish.RequestResult{End: publish.RequestEndBlocked}, nil
	})
	if !got.NotMe || got.Reject || got.Label != "phone" {
		t.Errorf("the run was given %+v, want the label phone and NotMe alone", got)
	}
}

func TestDeviceApproveHoldsTheRequestFlagsToStepOne(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("2f", 16)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"a request ID in another spelling", []string{"--request-id", strings.Repeat("2F", 16)}, "--request-id takes the request_id"},
		{"a flag of an invite beside --request-id", []string{"--request-id", id, "--compare"}, "--compare is for an invite"},
		{"--reject with no --request-id", []string{"--reject"}, "--reject comes only with --request-id"},
		{"--not-me with no --request-id", []string{"--not-me"}, "--not-me comes only with --request-id"},
		{"--not-me beside --reject", []string{"--request-id", id, "--not-me", "--reject"}, "takes at most 1 of"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, errOut := dispatchDevice(t, false, append([]string{"device", "approve", "phone", "--json"}, tc.args...))
			if code != ExitUsage || out != "" || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out, errOut, ExitUsage, tc.want)
			}
		})
	}
}
