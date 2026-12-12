package journey

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
)

// Coordinator is what the operator's steps need of a started coordinator; a test that has no containers gives a fake of
// its own.
type Coordinator interface {
	URL() string
	Pin() string
	KEKFile() string
	Command(ctx context.Context, args ...string) ([]byte, error)
}

// CreateTenant plays the operator: it runs `tenant create` for name with the anchor keys that the owner's tool printed and
// returns the account. The account is checked by [keys.AccountOf], so the 1 spelling that tlmaccess accepts is the 1 that this
// returns.
func CreateTenant(ctx context.Context, c Coordinator, name string, anchorKeys ...string) (keys.Account, error) {
	return CreateTenantFor(ctx, c, name, Anchor{Keys: anchorKeys})
}

func createTenant(ctx context.Context, c Coordinator, name string, anchorArgs []string) (keys.Account, error) {
	args := append([]string{"tenant", "create", "--kek", c.KEKFile(), "--name", name}, anchorArgs...)
	out, err := c.Command(ctx, args...)
	if err != nil {
		return keys.Account{}, fmt.Errorf("journey: %w", err)
	}
	// `tenant create` prints "created tenant ID".
	words := strings.Fields(string(out))
	if len(words) != 3 || words[0] != "created" || words[1] != "tenant" {
		return keys.Account{}, fmt.Errorf("journey: tenant create did not print \"created tenant ID\": it printed %s", canon.Quote(out))
	}
	acct, err := keys.AccountOf(words[2], c.URL(), c.Pin())
	if err != nil {
		return keys.Account{}, fmt.Errorf("journey: the tenant and the coordinator do not make an account: %w", err)
	}
	return acct, nil
}

// WriteToken writes the account token, "TENANT URL PIN" and a line end, to a new file at path that only the owner can read,
// as `tlmaccess init owner --token-file` takes. It refuses a path that exists.
func WriteToken(path string, a keys.Account) error {
	return writePrivate(path, "account token", fmt.Sprintf("%s %s %s\n", a.Tenant, a.URL, a.Pin))
}

// WriteJoinToken writes token and a line end to a new file at path that only the owner can read, for `tlmaccess init agent
// --token-file`. It refuses a path that exists, and no error holds the token.
func WriteJoinToken(path, token string) error {
	return writePrivate(path, "join token", token+"\n")
}

// WriteDeviceToken is [WriteJoinToken] for a device token, which [ParseDeviceToken] took from the owner's output and which
// `tlmaccess init --token-file` takes on the new device.
func WriteDeviceToken(path, token string) error {
	return writePrivate(path, "device token", token+"\n")
}

// writePrivate writes content to a new file at path with mode 0600, and refuses a path that exists. what names the content in
// an error, which never repeats content, because content is a secret.
func writePrivate(path, what, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the journey names the path, inside a directory that its test owns
	if err != nil {
		return fmt.Errorf("journey: write the %s: %w", what, err)
	}
	_, err = f.WriteString(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("journey: write the %s: %w", what, err)
	}
	return nil
}
