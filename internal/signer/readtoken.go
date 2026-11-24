package signer

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrReadTokenUnsupported is a signer that reads no device token. The caller then asks the owner for the token
	// itself, and the device's admin key can sign no publish after the first with this helper.
	ErrReadTokenUnsupported = errors.New("signer: the signer does not read a device token")
	// ErrTokenRefused is a helper that refused `read-token`. The caller stops, joins nothing and shows the reason, and
	// never asks the owner for the token after it.
	ErrTokenRefused = errors.New("signer: the helper refused to read a device token")
)

const (
	readTokenCmd     = "read-token"
	readTokenRefused = "refusing to read a token"
)

// ReadToken has the helper behind s read a device token from the owner on a surface of its own and hold its anchor; the
// answer is returned unparsed and holds the invite secret, which no error repeats. A helper's `unknown command` and a
// signer that is not an exec helper are [ErrReadTokenUnsupported], a refusal is [ErrTokenRefused], and any other failure
// wraps [ErrHelper] or [ErrHelperOutput].
func ReadToken(s ssh.Signer) (string, error) {
	e, err := execOf(s, ErrReadTokenUnsupported, "reads one")
	if err != nil {
		return "", err
	}
	line, err := e.run(nil, readTokenCmd)
	switch helperAnswer(err, unknownCommand, readTokenRefused) {
	case unknownCommand:
		return "", fmt.Errorf("%w: %w", ErrReadTokenUnsupported, err)
	case readTokenRefused:
		return "", fmt.Errorf("%w: %w", ErrTokenRefused, err)
	}
	switch {
	case err != nil:
		return "", err
	case line == "":
		return "", fmt.Errorf("%w: %s answered no token", ErrHelperOutput, readTokenCmd)
	}
	return line, nil
}
