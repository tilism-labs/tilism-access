package signer

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// ErrSealPubUnsupported is a signer that holds no seal key, such as a helper that answered `unknown command` to `seal-pub`
// at any exit status. It is the only answer of [SealPub] that a caller falls back on.
var ErrSealPubUnsupported = errors.New("signer: the signer holds no seal key")

const sealPubCmd = "seal-pub"

// SealPub asks the helper behind s for the public half of its seal key, in the 1 spelling of a read key's seal_key. The
// answer is untrusted and only well formed, so a caller still holds it to the policy before writing it. A helper's `unknown
// command` and a signer that is not an exec helper are [ErrSealPubUnsupported], and any other failure wraps [ErrHelper] or
// [ErrHelperOutput].
func SealPub(s ssh.Signer) (string, error) {
	e, err := execOf(s, ErrSealPubUnsupported, "holds one")
	if err != nil {
		return "", err
	}
	line, err := e.run(nil, sealPubCmd)
	if helperAnswer(err, unknownCommand) == unknownCommand {
		return "", fmt.Errorf("%w: %w", ErrSealPubUnsupported, err)
	}
	if err != nil {
		return "", err
	}
	if _, err := names.SealKey(line); err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrHelperOutput, sealPubCmd, err)
	}
	return line, nil
}
