package cmdtab

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/closure"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

func TestAccountCloseExitsByItsFormBeforeAnythingIsSigned(t *testing.T) {
	head := "sha256:" + strings.Repeat("ab", 32)
	keyFile := func(s *keys.State) {
		s.Keys[0].Signer = signer.Config{Kind: signer.KindFile, Path: "/home/me/.config/tilism/owner/laptop"}
	}
	tests := []struct {
		name string
		edit func(*keys.State)
		args []string
		code int
		says string
		call bool
	}{
		{"no --confirm-tenant", nil, []string{"account", "close", "--json"}, ExitUsage, "takes --confirm-tenant T", false},
		{"an argument", nil, []string{"account", "close", "extra", "--confirm-tenant", testAccount.Tenant, "--json"}, ExitUsage, "and no argument", false},
		{"a --confirm-head in the terminal's form", nil, []string{"account", "close", "--confirm-tenant", testAccount.Tenant, "--confirm-head", head}, ExitUsage, "--confirm-head is the yes", false},
		{"a --confirm-head that is no hash", nil, []string{"account", "close", "--confirm-tenant", testAccount.Tenant, "--json", "--confirm-head", "abc"}, ExitUsage, "--confirm-head takes the head's hash", false},
		{"the terminal's form in a call into the app", nil, []string{"account", "close", "--confirm-tenant", testAccount.Tenant}, ExitUsage, "runs account close --json alone", true},
		{"another account's T", nil, []string{"account", "close", "--confirm-tenant", "223e4567-e89b-42d3-a456-426614174000", "--json"}, ExitUsage, "of another account", false},
		{"an account with no published policy", nil, []string{"account", "close", "--confirm-tenant", testAccount.Tenant, "--json"}, ExitFailed, "Publish the account's first policy first", false},
		{"a key file that signs for this device", keyFile, []string{"account", "close", "--confirm-tenant", testAccount.Tenant, "--json"}, ExitFailed, "Close the account from the Tilism Access app", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := statusCall(t, machine.Stored{machine.Owner: machine.Done}, nil, nil)
			if tc.edit != nil {
				editOwnerState(t, c, tc.edit)
			}
			var out, errOut bytes.Buffer
			env := Env{Admin: c.Admin, Machine: c.Machine, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}
			ctx := t.Context()
			if tc.call {
				ctx = signer.WithCallbacks(ctx, func([]string, []byte) ([]byte, []byte, int, error) { return nil, nil, 1, nil }, nil)
			}
			if code := Dispatch(ctx, Commands(), env, tc.args); code != tc.code || out.Len() != 0 || !strings.Contains(errOut.String(), tc.says) {
				t.Errorf("%q = %d with stdout %q and stderr %q, want %d, no stdout and %q", tc.args, code, out.String(), errOut.String(), tc.code, tc.says)
			}
		})
	}
}

func TestAccountCloseDocumentIsJSONMdsExample(t *testing.T) {
	res := closure.Result{Followed: true, Tenant: "123e4567-e89b-42d3-a456-426614174000", Version: 7, Hash: "sha256:" + strings.Repeat("cd", 32),
		CreatedAt: time.Date(2026, 11, 2, 9, 30, 0, 0, time.UTC), Methods: []closure.Method{{Kind: "google", Name: "owner@example.test"}},
		Servers: 3, Agents: 1, Devices: 2, Threshold: 1, SignedBy: []string{"mac"}, Met: true, Signs: "mac", Closes: true,
		Signed: []string{"mac"}, Deleted: true, Ended: &publish.EndReport{Ended: true, Removed: []string{"/home/me/.config/tilism/owner-ended-20261126T020000Z"}}}
	examples := jsondoctest.Examples(t, "`tilism account close --confirm-tenant T --json [--confirm-head HASH]`")
	if len(examples) != 1 {
		t.Fatalf("the account close section holds %d json examples, want 1", len(examples))
	}
	var out bytes.Buffer
	if err := jsondoc.Write(&out, newCloseDoc(res, nil)); err != nil {
		t.Fatal(err)
	}
	if out.String() != examples[0] {
		t.Errorf("the document is\n%s\nwant\n%s", out.String(), examples[0])
	}
	if doc := newCloseDoc(closure.Result{Followed: true}, closure.ErrNotKnown); doc.Stop == nil || *doc.Stop != "not-known" || doc.Ended != nil {
		t.Errorf("the stop of an unsupported deleted is %v with ended %v, want not-known and none", doc.Stop, doc.Ended)
	}
}

func editOwnerState(t *testing.T, c *Call, edit func(*keys.State)) {
	t.Helper()
	paths, err := localstate.Resolve(c.Machine.Getenv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.Load(paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	edit(&s)
	if err := keys.Save(paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}
