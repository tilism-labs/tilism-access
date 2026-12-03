package cakey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

var ErrKeyType = errors.New("cakey: the key is not an ed25519 key")

// LoadFile returns the signer of the unencrypted OpenSSH private key at path, which must be Ed25519 and pass
// [ReadPrivateFile] as the user uid's. A missing file is [fs.ErrNotExist].
func LoadFile(path string, uid int) (ssh.Signer, error) {
	raw, err := ReadPrivateFile(path, uid)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	s, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("cakey: %s: %w", path, err)
	}
	if t := s.PublicKey().Type(); t != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("%w: %s is a %s key", ErrKeyType, path, t)
	}
	return s, nil
}

// CreateFile makes an Ed25519 key at path and returns its signer. The file is written whole, synced and linked into
// place with mode 0600, so a crash leaves no half a key, and a file already at path, a link included, is refused.
func CreateFile(path string) (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cakey: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "Tilism Access routine CA")
	if err != nil {
		return nil, fmt.Errorf("cakey: %w", err)
	}
	raw := pem.EncodeToMemory(block)
	defer clear(raw)
	if err := keys.WriteNewKeyFile(path, raw); err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cakey: %w", err)
	}
	return s, nil
}
