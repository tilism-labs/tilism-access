package recoverykey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// sealRounds is the bcrypt rounds that [Seal] writes, as `ssh-keygen -a 100` does. It is the cost of a guess at the
// passphrase of a file that was copied off the device.
const sealRounds = 100

var (
	// ErrEmptyPassphrase is a passphrase of no bytes, which a writer refuses because the passphrase is all that protects the
	// file off a device.
	ErrEmptyPassphrase = errors.New("recoverykey: the passphrase is empty")
	ErrScalar          = errors.New("recoverykey: the scalar is not a P-256 private key")
)

type privateSection struct {
	Check1, Check2 uint32
	KeyType        string
	Curve          string
	Point          []byte
	D              *big.Int
	Comment        string
}

// Seal writes the recovery key file of the P-256 key whose private key is scalar, its 32 bytes in big-endian order, encrypted
// under passphrase, with comment as the comment of the key. It refuses an empty passphrase with [ErrEmptyPassphrase] and a
// scalar that is no P-256 key with [ErrScalar], and it never returns a file that [Check] refuses. The caller zeroes scalar
// and passphrase.
func Seal(scalar, passphrase []byte, comment string) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, ErrScalar
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	random := make([]byte, 4+saltLen)
	if _, err := rand.Read(random); err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	check := uint32(random[0])<<24 | uint32(random[1])<<16 | uint32(random[2])<<8 | uint32(random[3])
	salt := random[4:]
	section := ssh.Marshal(privateSection{
		Check1: check, Check2: check, KeyType: pub.Type(), Curve: "nistp256",
		Point: point, D: new(big.Int).SetBytes(scalar), Comment: comment,
	})
	for pad := byte(1); len(section)%aes.BlockSize != 0; pad++ {
		section = append(section, pad)
	}
	derived := bcryptPbkdf(passphrase, salt, sealRounds, 32+aes.BlockSize)
	defer clear(derived)
	block, err := aes.NewCipher(derived[:32])
	if err != nil {
		return nil, fmt.Errorf("recoverykey: %w", err)
	}
	cipher.NewCTR(block, derived[32:]).XORKeyStream(section, section) //nolint:gosec // G407: the IV is bcrypt_pbkdf output beside the key, as the OpenSSH key format derives it

	opts := ssh.Marshal(bcryptOptions{Salt: string(salt), Rounds: sealRounds})
	body := ssh.Marshal(header{
		CipherName: cipherName, KdfName: kdfName, KdfOpts: string(opts), NumKeys: 1,
		Rest: ssh.Marshal(keySection{PubKey: pub.Marshal(), Private: section}),
	})
	file := pem.EncodeToMemory(&pem.Block{Type: pemLabel, Bytes: append([]byte(authMagic), body...)})
	// A backup of the Seal test that holds what x/crypto writes to the reader: a change of it fails here, before any file
	// reaches an owner.
	if _, err := Check(file, ssh.MarshalAuthorizedKey(pub)); err != nil {
		return nil, fmt.Errorf("recoverykey: the file that was written is not a recovery key file: %w", err)
	}
	return file, nil
}
