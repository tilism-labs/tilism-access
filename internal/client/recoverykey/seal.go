package recoverykey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrEmptyPassphrase is a passphrase of no bytes, which a writer refuses because the passphrase is all that protects the
	// file off a device.
	ErrEmptyPassphrase = errors.New("recoverykey: the passphrase is empty")
	ErrScalar          = errors.New("recoverykey: the scalar is not a P-256 private key")
)

// Seal writes the recovery key file of the P-256 key whose private key is scalar, its 32 bytes in big-endian order, encrypted
// under passphrase, with comment as the comment of the key. It refuses an empty passphrase with [ErrEmptyPassphrase] and a
// scalar that is no P-256 key with [ErrScalar], and it never returns a file that [Check] refuses. The caller zeroes scalar and
// passphrase.
func Seal(scalar, passphrase []byte, comment string) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, ErrScalar
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, comment, passphrase)
	if err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	file := pem.EncodeToMemory(block)
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	// A backup of the Seal test that holds what x/crypto writes to the reader: a change of it fails here, before any file
	// reaches an owner.
	if _, err := Check(file, ssh.MarshalAuthorizedKey(pub)); err != nil {
		return nil, fmt.Errorf("recoverykey: the file that was written is not a recovery key file: %w", err)
	}
	return file, nil
}
