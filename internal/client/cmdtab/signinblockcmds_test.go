package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const (
	signinBlockHeading   = "`tilism signin block --method ID --json`"
	signinBlocksHeading  = "`tilism signin blocks --json`"
	signinUnblockHeading = "`tilism signin unblock BLOCK_ID --json`"
)

func exampleBlocks() []publish.JoinBlock {
	email, label := "ada@example.com", "Ada's iPad"
	return []publish.JoinBlock{
		{BlockID: strings.Repeat("3c", 16), BlockedAt: time.Unix(1_700_000_000, 0),
			Identity: publish.PendingIdentity{MethodID: strings.Repeat("4a", 16), Method: "apple", Email: &email}},
		{BlockID: strings.Repeat("5d", 16), BlockedAt: time.Date(2023, 11, 13, 8, 0, 0, 0, time.UTC),
			Identity: publish.PendingIdentity{MethodID: strings.Repeat("6b", 16), Method: "passkey", PasskeyLabel: &label}},
	}
}

func TestSigninBlockCommandsPrintTheExamplesOfJSONMd(t *testing.T) {
	blocks := exampleBlocks()
	blockExamples := jsondoctest.Examples(t, signinBlockHeading)
	listExamples := jsondoctest.Examples(t, signinBlocksHeading)
	liftExamples := jsondoctest.Examples(t, signinUnblockHeading)
	if len(blockExamples) != 1 || len(listExamples) != 2 || len(liftExamples) != 1 {
		t.Fatalf("the sections hold %d, %d and %d json examples, want 1, 2 and 1", len(blockExamples), len(listExamples), len(liftExamples))
	}
	run := func(t *testing.T, flags map[string][]string, args []string, do func(context.Context, *Call) error) string {
		t.Helper()
		var out bytes.Buffer
		if err := do(t.Context(), &Call{Args: args, Stdout: &out, flags: flags}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	id := strings.Repeat("4a", 16)
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"a block of the method", run(t, map[string][]string{"json": nil, "method": {id}}, nil, func(ctx context.Context, c *Call) error {
			return signinBlockWith(ctx, c, func(context.Context, string) (publish.JoinBlock, error) { return blocks[0], nil })
		}), blockExamples[0]},
		{"2 blocks, newest first", run(t, map[string][]string{"json": nil}, nil, func(ctx context.Context, c *Call) error {
			return signinBlocksWith(ctx, c, func(context.Context) ([]publish.JoinBlock, error) { return blocks, nil })
		}), listExamples[0]},
		{"no block", run(t, map[string][]string{"json": nil}, nil, func(ctx context.Context, c *Call) error {
			return signinBlocksWith(ctx, c, func(context.Context) ([]publish.JoinBlock, error) { return nil, nil })
		}), listExamples[1]},
		{"a lift that the service took", run(t, map[string][]string{"json": nil}, []string{blocks[0].BlockID}, func(ctx context.Context, c *Call) error {
			return signinUnblockWith(ctx, c, func(context.Context, string) error { return nil })
		}), liftExamples[0]},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s: the command printed\n%s\nwant the example of cmd/tilism/JSON.md\n%s", tc.name, tc.got, tc.want)
		}
	}
}

func TestSigninBlockCommandsRefuseAFormThatIsNotTheirsBeforeTheyRead(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("3c", 16)
	refused := errors.New("the coordination service holds no block with this ID, so nothing was lifted")
	tests := []struct {
		name     string
		flags    map[string][]string
		repeated []string
		args     []string
		do       func(*Call, *int) error
		runs     int
		wantExit int
		want     string
	}{
		{name: "block with no --json", flags: map[string][]string{"method": {id}}, wantExit: ExitUsage, want: "takes --json", do: blockRun(nil)},
		{name: "block with no --method", flags: map[string][]string{"json": nil}, wantExit: ExitUsage, want: "takes --method ID once", do: blockRun(nil)},
		{name: "block with --method twice", flags: map[string][]string{"json": nil, "method": {id}}, repeated: []string{"method"}, wantExit: ExitUsage, want: "takes --method ID once", do: blockRun(nil)},
		{name: "block with an argument", flags: map[string][]string{"json": nil, "method": {id}}, args: []string{id}, wantExit: ExitUsage, want: "takes no arguments", do: blockRun(nil)},
		{name: "block of an ID that the run calls a usage error", flags: map[string][]string{"json": nil, "method": {"ada"}}, wantExit: ExitUsage, want: "usage", runs: 1,
			do: blockRun(&publish.UsageError{Err: errors.New("usage")})},
		{name: "unblock with no ID", flags: map[string][]string{"json": nil}, wantExit: ExitUsage, want: "takes 1 argument", do: unblockRun(nil)},
		{name: "unblock with 2 IDs", flags: map[string][]string{"json": nil}, args: []string{id, id}, wantExit: ExitUsage, want: "takes 1 argument", do: unblockRun(nil)},
		{name: "unblock with no --json", args: []string{id}, wantExit: ExitUsage, want: "takes --json", do: unblockRun(nil)},
		{name: "a lift that the service refused", flags: map[string][]string{"json": nil}, args: []string{id}, wantExit: ExitFailed, want: "nothing was lifted", runs: 1, do: unblockRun(refused)},
		{name: "blocks with an argument", flags: map[string][]string{"json": nil}, args: []string{id}, wantExit: ExitUsage, want: "takes no arguments",
			do: func(c *Call, ran *int) error {
				return signinBlocksWith(context.Background(), c, func(context.Context) ([]publish.JoinBlock, error) { *ran++; return nil, nil })
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			ran := 0
			err := tc.do(&Call{Args: tc.args, Stdout: &out, flags: tc.flags, repeated: tc.repeated}, &ran)
			if code := exitCode(err, false); code != tc.wantExit || out.Len() != 0 || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("exit %d with the error %v and stdout %q, want exit %d, no stdout and %q", code, err, out.String(), tc.wantExit, tc.want)
			}
			if ran != tc.runs {
				t.Errorf("the run behind the command was reached %d times, want %d", ran, tc.runs)
			}
		})
	}
}

func blockRun(err error) func(*Call, *int) error {
	return func(c *Call, ran *int) error {
		return signinBlockWith(context.Background(), c, func(context.Context, string) (publish.JoinBlock, error) {
			*ran++
			return publish.JoinBlock{}, err
		})
	}
}

func unblockRun(err error) func(*Call, *int) error {
	return func(c *Call, ran *int) error {
		return signinUnblockWith(context.Background(), c, func(context.Context, string) error { *ran++; return err })
	}
}
