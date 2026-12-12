package journey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

const (
	testURL    = "https://10.1.2.1:8443"
	testPin    = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testTenant = "6f1c2a9e-0b7d-4c53-9a41-2d8e5f7a1b30"

	// parseSeed is the invite secret of parseToken, which no error may hold.
	parseSeed = "0101010101010101010101010101010101010101010101010101010101010101"
)

var parseToken = strings.Join([]string{
	"tlmaccess-join-v2", "build-agent", testTenant, testURL, testPin, "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f",
	"c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa", parseSeed, "3",
	"sha256:abababababababababababababababababababababababababababababababab",
}, " ")

// parseDeviceToken is a device token: the words of a join token after its own first word (join.DecodeDeviceToken).
var parseDeviceToken = strings.Replace(parseToken, "tlmaccess-join-v2", "tlmaccess-device-v1", 1)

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

func TestWriteJoinAndDeviceTokensWriteItOnceAndForOwnerOnly(t *testing.T) {
	for _, c := range []struct {
		name  string
		write func(path, token string) error
		token string
	}{
		{"a join token", WriteJoinToken, parseToken},
		{"a device token", WriteDeviceToken, parseDeviceToken},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "join.token")
			if err := c.write(path, c.token); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path) //nolint:gosec // G304: a file that the test made
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != c.token+"\n" {
				t.Errorf("token file has %d bytes, want the token and a line end", len(got))
			}
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("token file mode: %v, %v, want 0600", fi, err)
			}
			if err := c.write(path, c.token); err == nil || strings.Contains(err.Error(), parseSeed) {
				t.Errorf("a second write returned %v, want a refusal that holds no token", err)
			}
		})
	}
}
