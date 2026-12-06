package cmdtab

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const (
	caHostHeading    = "`tilism ca host SERVER --json [--no-tpm]`"
	caManagedHeading = "`tilism ca managed --json [--confirm-move HASH]`"
)

func TestCAMoveJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	host, managed := jsondoctest.Examples(t, caHostHeading), jsondoctest.Examples(t, caManagedHeading)
	if len(host) != 3 || len(managed) != 2 {
		t.Fatalf("the sections hold %d and %d json examples, want 3 (the move, the unchanged CA and the old report) and 2 (the preview and the grants)", len(host), len(managed))
	}
	head := &keys.Head{Version: 9, Hash: "sha256:0f8a5c3e7d1b4a6c92e0b8d4f6a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5", Threshold: 1}
	warning := `The grant to "bot" as "deploy" on "web1" opens a plain shell, so Tilism Access's hosted CA can sign a certificate that turns on a terminal as that account. A command on the grant, or a from address on the agent, bounds it.`
	confirm := publish.CAConfirmStop{Err: publish.ErrCAConfirm, Warnings: []string{warning},
		Hash: "sha256:6b0d3f5a7c9e1b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d"}
	grants := publish.CAGrantsStop{Err: publish.ErrCAManagedGrants, Found: []policy.Finding{
		{Line: 9, Message: "grants[0].ttl_s: policydoc: breaks a rule of the format: 7200, and the routine CA is run by the vendor, whose certificates last at most 3600 (Invalid)"},
		{Line: 10, Message: `grants[1].as: policydoc: breaks a rule of the format: "ops" gives the account "ops", which reaches root (role "ops" has sudo), and the routine CA is run by the vendor (Invalid)`},
	}}
	tests := []struct {
		name      string
		published *keys.Head
		err       error
		example   string
		code      int
	}{
		{"a move that the coordination service holds", head, nil, host[0], 0},
		{"a CA that the head names already", nil, fmt.Errorf("the report: %w", publish.ErrCAUnchanged), host[1], 0},
		{"a server that has not reported", nil, fmt.Errorf("%w. web1 hasn't reported in the last 10 minutes", publish.ErrOldReport), host[2], ExitFailed},
		{"grants that open a plain shell to the hosted CA", nil, confirm, managed[0], ExitFailed},
		{"grants that rule 15 refuses", nil, grants, managed[1], ExitFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := endCAMove(&out, tc.published, tc.err)
			code := 0
			var exit *ExitError
			if errors.As(err, &exit) {
				code = exit.Code
			}
			if code != tc.code || out.String() != tc.example {
				t.Errorf("the move ended with exit %d and %q, want %d and %q", code, out.String(), tc.code, tc.example)
			}
		})
	}
}

func TestACAMoveEndsWithNoDocumentWhenTheRunNeverStarted(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"a busy lock", fmt.Errorf("owner: %w", localstate.ErrBusy), ExitBusy},
		{"a locked read key", fmt.Errorf("read key: %w", keys.ErrReadKeyLocked), ExitLocked},
		{"a usage error", &publish.UsageError{Err: errors.New("web 1 is not a host name")}, ExitUsage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := exitCode(endCAMove(&out, nil, tc.err), false); code != tc.code || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q, want %d and none", code, out.String(), tc.code)
			}
		})
	}
}

func TestTheCAMoveFormsHoldTheirCommandLineBeforeTouchingAnyState(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name   string
		args   []string
		inCall bool
		want   string
	}{
		{"ca host --json with a name that is no host name", []string{"ca", "host", "Web 1", "--json"}, false, "is not a host name"},
		{"ca host in a call with no --json", []string{"ca", "host", "web1"}, true, "Run it with --json"},
		{"ca host with --confirm-move, which only ca managed has", []string{"ca", "host", "web1", "--json", "--confirm-move", hash}, false, "unknown flag"},
		{"ca managed in a call with no --json", []string{"ca", "managed"}, true, "Run it with --json"},
		{"ca managed --confirm-move with no --json", []string{"ca", "managed", "--confirm-move", hash}, false, "flag of ca managed --json"},
		{"ca managed --confirm-move that is no hash", []string{"ca", "managed", "--json", "--confirm-move", "yes"}, false, "sha256:"},
		{"ca managed --confirm-move twice", []string{"ca", "managed", "--json", "--confirm-move", hash, "--confirm-move", hash}, false, "at most once"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			dir := t.TempDir()
			getenv := func(k string) string {
				if k == "XDG_CONFIG_HOME" {
					return dir
				}
				return ""
			}
			ctx := t.Context()
			if tc.inCall {
				ctx = signer.WithCallbacks(ctx, nil, nil)
			}
			env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdout: &out, Stderr: &errOut}
			if code := Dispatch(ctx, Commands(), env, tc.args); code != ExitUsage || !strings.Contains(errOut.String(), tc.want) || out.Len() != 0 {
				t.Errorf("exit %d with stdout %q and stderr %q, want exit %d, no stdout and %q", code, out.String(), errOut.String(), ExitUsage, tc.want)
			}
		})
	}
}
