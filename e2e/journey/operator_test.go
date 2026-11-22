package journey

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

const (
	testURL    = "https://10.1.2.1:8443"
	testPin    = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testTenant = "6f1c2a9e-0b7d-4c53-9a41-2d8e5f7a1b30"
)

type fakeCoordinator struct {
	out  string
	args []string
}

func (f *fakeCoordinator) URL() string     { return testURL }
func (f *fakeCoordinator) Pin() string     { return testPin }
func (f *fakeCoordinator) KEKFile() string { return "/work/kek" }
func (f *fakeCoordinator) Command(_ context.Context, args ...string) ([]byte, error) {
	f.args = args
	return []byte(f.out), nil
}

func TestCreateTenantReturnsAnAccountThatTilismReads(t *testing.T) {
	for _, c := range []struct {
		name    string
		out     string
		keys    []string
		wantErr bool
	}{
		{"a tenant", "created tenant " + testTenant + "\n", []string{"ssh-ed25519 AAAA one", "ssh-ed25519 BBBB two"}, false},
		{"output that is not the tenant's id line", "ok\n", []string{"ssh-ed25519 AAAA one"}, true},
		{"an id that is not a UUID", "created tenant not-a-uuid\n", []string{"ssh-ed25519 AAAA one"}, true},
		{"no anchor key", "created tenant " + testTenant + "\n", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeCoordinator{out: c.out}
			acct, err := CreateTenant(t.Context(), f, "acme", c.keys...)
			if (err != nil) != c.wantErr {
				t.Fatalf("CreateTenant returned %v, want error %v", err, c.wantErr)
			}
			if c.wantErr {
				return
			}
			if want := (keys.Account{Tenant: testTenant, URL: testURL, Pin: testPin}); acct != want {
				t.Errorf("account = %+v, want %+v", acct, want)
			}
			want := []string{"tenant", "create", "--kek", "/work/kek", "--name", "acme", "--anchor-key", c.keys[0], "--anchor-key", c.keys[1]}
			if !slices.Equal(f.args, want) {
				t.Errorf("Command got %q, want %q", f.args, want)
			}
		})
	}
}

func TestWriteTokenWritesThe3WordsOnceAndForOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.token")
	acct := keys.Account{Tenant: testTenant, URL: testURL, Pin: testPin}
	if err := WriteToken(path, acct); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Join([]string{testTenant, testURL, testPin}, " ") + "\n"; string(got) != want {
		t.Errorf("token file = %q, want %q", got, want)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode: %v, %v, want 0600", fi, err)
	}
	if err := WriteToken(path, acct); err == nil {
		t.Error("WriteToken replaced a token that exists")
	}
}

func TestWriteJoinTokenWritesItOnceAndForOwnerOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "join.token")
	if err := WriteJoinToken(path, parseToken); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != parseToken+"\n" {
		t.Errorf("token file has %d bytes, want the token and a line end", len(got))
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode: %v, %v, want 0600", fi, err)
	}
	if err := WriteJoinToken(path, parseToken); err == nil || strings.Contains(err.Error(), parseSeed) {
		t.Errorf("a second WriteJoinToken returned %v, want a refusal that holds no token", err)
	}
}
