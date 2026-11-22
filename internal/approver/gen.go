package approver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

// GenerateKey makes the delegate's ed25519 key at path and returns its public key line for a delegation. It never replaces a
// file that exists or follows a link at path, so running it twice cannot lose a key that signs for a delegation.
func GenerateKey(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("approver: the key file %q is not an absolute path", path)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("approver: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "tlmaccess approver")
	if err != nil {
		return "", fmt.Errorf("approver: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", fmt.Errorf("approver: %w", err)
	}
	if err := keys.WriteNewKeyFile(path, pem.EncodeToMemory(block)); err != nil {
		return "", fmt.Errorf("approver: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}
