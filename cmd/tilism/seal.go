package main

// The iPhone app's writer of a software recovery key file, which TilismSealRecoveryKey (archive.go) exports. It is plain Go
// so that it is tested without the archive tag and cgo.

import (
	"errors"

	"github.com/tilism-labs/tilism-access/internal/client/recoverykey"
)

// The refusals of TilismSealRecoveryKey, by name. sealInternal is every other failure, and says nothing of the input.
const (
	sealEmptyPassphrase = "EmptyPassphrase"
	sealScalar          = "Scalar"
	sealTooLong         = "TooLong"
	sealInternal        = "internal"
)

// maxSealPassphrase and maxSealComment bound the passphrase and the comment that TilismSealRecoveryKey copies, so that the app
// can't make Go copy more. The scalar needs no bound of its own: one that is not 32 bytes is no P-256 key, and no more than
// maxSealScalar+1 bytes of it are copied.
const (
	maxSealScalar     = 32
	maxSealPassphrase = 1 << 10
	maxSealComment    = 256
)

// sealRecoveryKey is TilismSealRecoveryKey without the C types. It returns the file's PEM and "", or nil and the refusal's name:
// sealTooLong for a passphrase or a comment over its bound, sealEmptyPassphrase, sealScalar, or sealInternal. It zeroes scalar
// and passphrase, the copies TilismSealRecoveryKey made, before it returns, but not the copies that [recoverykey.Seal] makes.
func sealRecoveryKey(scalar, passphrase, comment []byte) (file []byte, refusal string) {
	defer clear(scalar)
	defer clear(passphrase)
	if len(passphrase) > maxSealPassphrase || len(comment) > maxSealComment {
		return nil, sealTooLong
	}
	file, err := recoverykey.Seal(scalar, passphrase, string(comment))
	switch {
	case err == nil:
		return file, ""
	case errors.Is(err, recoverykey.ErrEmptyPassphrase):
		return nil, sealEmptyPassphrase
	case errors.Is(err, recoverykey.ErrScalar):
		return nil, sealScalar
	}
	return nil, sealInternal
}
