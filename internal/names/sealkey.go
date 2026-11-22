package names

import (
	"crypto/ecdh"
	"encoding/base64"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// SealKeyLen is the length of a seal key as written, the standard padded base64 of the 65 bytes of an uncompressed
// P-256 point.
const SealKeyLen = 88

// SealKey parses s as a seal key: the standard padded base64 of an uncompressed SEC 1 P-256 point, in that 1 spelling.
// It refuses an off-curve point and the point at infinity, so no seal key gives a DH output that an attacker can
// predict. A refusal wraps [ErrKey] and never repeats s past the cap that a quote of attacker text has.
func SealKey(s string) (*ecdh.PublicKey, error) {
	refuse := func(why string) (*ecdh.PublicKey, error) {
		return nil, canon.Refuse(ErrKey, "the seal key %s is %s", canon.Quote([]byte(s)), why)
	}
	if len(s) != SealKeyLen {
		return refuse("not 88 bytes")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	// Go's decoder skips line breaks, so a key that decodes is held to the 1 spelling by encoding it again.
	if err != nil || base64.StdEncoding.EncodeToString(raw) != s {
		return refuse("not standard padded base64")
	}
	k, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return refuse("not an uncompressed P-256 point other than the point at infinity")
	}
	return k, nil
}
