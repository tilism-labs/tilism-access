package svc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	leafPrefix = "sha256:"
	caPrefix   = "ca-sha256:"
	hexLen     = 2 * sha256.Size
)

// Pin names one certificate by the SHA-256 of its DER. The zero Pin names nothing and matches nothing.
type Pin struct{ s string }

// ParsePin reads a pin in its one spelling and refuses every other, including upper-case hex, which it never
// re-encodes.
func ParsePin(s string) (Pin, error) {
	var body string
	switch {
	case strings.HasPrefix(s, leafPrefix):
		body = s[len(leafPrefix):]
	case strings.HasPrefix(s, caPrefix):
		body = s[len(caPrefix):]
	default:
		return Pin{}, fmt.Errorf("%w: want sha256: or ca-sha256: followed by %d hex characters", ErrPinSyntax, hexLen)
	}
	if len(body) != hexLen {
		return Pin{}, fmt.Errorf("%w: want %d hex characters, got %d", ErrPinSyntax, hexLen, len(body))
	}
	if !names.ValidHex32(body) {
		return Pin{}, fmt.Errorf("%w: hex must be the lower-case digits 0-9 and a-f", ErrPinSyntax)
	}
	return Pin{s}, nil
}

func LeafPin(der []byte) Pin {
	h := sha256.Sum256(der)
	return Pin{leafPrefix + hex.EncodeToString(h[:])}
}

func CAPin(der []byte) Pin {
	h := sha256.Sum256(der)
	return Pin{caPrefix + hex.EncodeToString(h[:])}
}

func (p Pin) String() string { return p.s }

func (p Pin) IsZero() bool { return p.s == "" }

func (p Pin) IsCA() bool { return strings.HasPrefix(p.s, caPrefix) }

// Matches reports whether der is the certificate p names. The prefix is part of what is compared, so the leaf pin and
// the CA pin of one certificate differ, and the zero Pin matches nothing.
func (p Pin) Matches(der []byte) bool {
	if p.IsCA() {
		return p == CAPin(der)
	}
	return p == LeafPin(der)
}
