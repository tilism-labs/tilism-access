package cmdtab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

func TestPublishJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism publish --json [--change ID]`")
	if len(examples) != 4 {
		t.Fatalf("the publish --json section holds %d json examples, want the 4 of its steps", len(examples))
	}
	backup2 := keys.StagedChange{ID: "k-f25aaa477c7bab897cdcead8169a739d", Kind: keys.KindKeyAdd, Label: "backup-2"}
	phone := keys.StagedChange{ID: "k-99d5b900d0abe2713dd4e786b21befa5", Kind: keys.KindKeyAdd, Label: "phone"}
	threshold := keys.StagedChange{ID: "t-2", Kind: keys.KindThreshold, Threshold: 2}
	v14 := &keys.Head{Version: 14, Hash: "sha256:187c698c306756806c09c7fb8241db4d7b60ddbb9c7a718946ab1e9d55f31526", Threshold: 1}
	v1 := &keys.Head{Version: 1, Hash: "sha256:bb2959bd3ddce640f5fbfa76b01132d7e0b0f50f95c7bfef24ec17fdc3614e7e", Threshold: 1}
	tests := []struct {
		name    string
		result  publish.AppResult
		example int
		code    int
		err     error
	}{
		{"a published change", publish.AppResult{Changes: []keys.StagedChange{backup2}, Policy: v14, PostedTo: []string{"app1", "db1", "web1"}, Refused: []string{}}, 0, 0, nil},
		{"other changes staged", publish.AppResult{Changes: []keys.StagedChange{backup2, phone, threshold}, Waiting: publish.WaitOtherChanges}, 1, ExitLook, nil},
		{"a head that moved", publish.AppResult{Changes: []keys.StagedChange{backup2}, Waiting: publish.WaitHeadMoved}, 2, ExitLook, nil},
		{"the first publish", publish.AppResult{Policy: v1}, 3, 0, nil},
		{"a run that fails", publish.AppResult{Policy: v1}, -1, ExitFailed, errors.New("the helper refused")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			c := &Call{Stdout: &out, flags: map[string][]string{"json": nil}}
			err := publishJSONWith(t.Context(), c, func(context.Context, string) (publish.AppResult, error) { return tc.result, tc.err })
			code := 0
			var exit *ExitError
			switch {
			case errors.As(err, &exit):
				code = exit.Code
			case err != nil:
				code = ExitFailed
			}
			want := ""
			if tc.example >= 0 {
				want = examples[tc.example]
			}
			if code != tc.code || out.String() != want {
				t.Errorf("publish --json exited %d (%v) and printed\n%s\nwant exit %d and\n%s", code, err, out.String(), tc.code, want)
			}
		})
	}
}

func TestPublishJSONWaitsForTheRemovalThatHoldsEveryPublish(t *testing.T) {
	var out bytes.Buffer
	c := &Call{Stdout: &out, flags: map[string][]string{"json": nil}}
	err := publishJSONWith(t.Context(), c, func(context.Context, string) (publish.AppResult, error) {
		return publish.AppResult{}, fmt.Errorf("%w. It removes the device \"mac\"", publish.ErrRemovalHold)
	})
	var exit *ExitError
	var doc publishDoc
	if !errors.As(err, &exit) || exit.Code != ExitLook || json.Unmarshal(out.Bytes(), &doc) != nil || !slices.Equal(doc.WaitingFor, []string{publish.WaitRemoval}) || doc.Policy != nil || len(doc.Changes) != 0 {
		t.Errorf("publish --json = %v and printed\n%s\nwant exit 3 at the removal wait with nothing published", err, out.String())
	}
}

func TestPublishJSONGivesTheRunItsChange(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string][]string
		want  string
	}{
		{"no --change", map[string][]string{"json": nil}, ""},
		{"an ID", map[string][]string{"json": nil, "change": {"k-ab cd"}}, "k-ab cd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			c := &Call{Stdout: &bytes.Buffer{}, flags: tc.flags}
			err := publishJSONWith(t.Context(), c, func(_ context.Context, change string) (publish.AppResult, error) {
				got = change
				return publish.AppResult{}, nil
			})
			if err != nil || got != tc.want {
				t.Errorf("the run got the change %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestPublishJSONRenewsOnlyWithRepublish(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string][]string
		want  bool
	}{
		{"with --republish", map[string][]string{"json": nil, "republish": nil}, true},
		{"without --republish", map[string][]string{"json": nil}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &Call{Stdout: &bytes.Buffer{}, flags: tc.flags}
			if got := c.appPublisher().Republish; got != tc.want {
				t.Errorf("the publisher of %v has Republish %v, want %v", tc.flags, got, tc.want)
			}
		})
	}
}

func TestPublishWithNoJSONIsRefusedInACall(t *testing.T) {
	call := signer.WithCallbacks(t.Context(), func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
	var out, errOut bytes.Buffer
	env := Env{Machine: machine.New(func(string) string { return "" }), Stdout: &out, Stderr: &errOut}
	code := Dispatch(call, Commands(), env, []string{"publish"})
	if code != ExitUsage || out.Len() != 0 || !bytes.Contains(errOut.Bytes(), []byte("needs a terminal")) {
		t.Errorf("publish in a call exited %d with stdout %q and stderr %q, want a usage error that says it needs a terminal", code, out.String(), errOut.String())
	}
}

func TestACallRemovesEveryPassphraseFileBeforeItRefusesTheRecoveryFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		says string
	}{
		{"publish --json with a relative --recovery-key", []string{"publish", "--json", "--recovery-key", "recovery-1", "--recovery-passphrase-file", passPlaceholder},
			"--recovery-key takes an absolute path"},
		{"console move --json with --recovery-passphrase-file twice",
			[]string{"console", "move", "--json", "--recovery-key", "/k", "--recovery-passphrase-file", passPlaceholder, "--recovery-passphrase-file", passPlaceholder, "--", "https://console2.example.com"},
			"comes at most once"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := slices.Clone(tc.args)
			passFiles := placePassFiles(t, args)
			getenv := func(k string) string { return map[string]string{"XDG_CONFIG_HOME": filepath.Join(dir, "config")}[k] }
			var out, errOut bytes.Buffer
			env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdout: &out, Stderr: &errOut}
			code := Dispatch(signer.WithCallbacks(t.Context(), nil, nil), Commands(), env, args)
			if code != ExitUsage || out.Len() != 0 || !bytes.Contains(errOut.Bytes(), []byte(tc.says)) {
				t.Errorf("%v in a call exited %d with stdout %q and stderr %q, want exit 2 saying %q", args, code, out.String(), errOut.String(), tc.says)
			}
			wantPassFilesGone(t, passFiles)
		})
	}
}

func TestPublishRefusesThePhonesRecoveryKeyOutsideACall(t *testing.T) {
	dir := t.TempDir()
	pass := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(pass, []byte("a passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string { return map[string]string{"XDG_CONFIG_HOME": filepath.Join(dir, "config")}[k] }
	var out, errOut bytes.Buffer
	env := Env{Admin: keys.New(getenv), Machine: machine.New(getenv), Stdout: &out, Stderr: &errOut}
	code := Dispatch(t.Context(), Commands(), env, []string{"publish", "--json", "--recovery-key", filepath.Join(dir, "recovery-1"), "--recovery-passphrase-file", pass})
	if code != ExitUsage || out.Len() != 0 || !bytes.HasPrefix(errOut.Bytes(), []byte("tilism: ")) || !bytes.Contains(errOut.Bytes(), []byte("iPhone")) {
		t.Errorf("publish outside a call exited %d with stdout %q and stderr %q, want a usage error whose tilism: line names the iPhone", code, out.String(), errOut.String())
	}
	if _, err := os.Lstat(pass); err != nil {
		t.Errorf("the passphrase file: %v, want it kept by a refusal that opens nothing", err)
	}
}
