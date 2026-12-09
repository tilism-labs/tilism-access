package cakey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
)

var ErrKeyType = errors.New("cakey: the key is not of the type of its role")

// LoadFile returns the signer of the unencrypted OpenSSH private key at path, which must be of a type of role and pass
// [ReadPrivateFile] as the user uid's. A missing file is [fs.ErrNotExist].
func LoadFile(path string, uid int, role names.KeyRole) (ssh.Signer, error) {
	raw, err := ReadPrivateFile(path, uid)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	s, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("cakey: %s: %w", path, err)
	}
	if !role.Allows(s.PublicKey()) {
		return nil, fmt.Errorf("%w: %s is a %s key", ErrKeyType, path, s.PublicKey().Type())
	}
	return s, nil
}

// CreateFile makes an ECDSA P-384 key at path, of [names.FileCAKey] and of [names.RelayKey], and returns its signer. The
// file is written whole, synced and linked into place with mode 0600, so a crash leaves no half a key, and a file already
// at path, a link included, is refused.
func CreateFile(path string) (ssh.Signer, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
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
