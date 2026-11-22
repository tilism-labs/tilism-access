package policydoc

import (
	"crypto/ecdsa"
	"encoding/base64"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// readKeys refuses 2 read keys that share a seal key, because an invite sealed to 1 device must open on that device
// alone, so a duplicate is refused with [ErrKey].
func readKeys(keys List[ReadKey], key func(at, line string) (ssh.PublicKey, error)) error {
	seen := map[string]string{}
	for i, k := range keys.All() {
		at := canon.PathIndex("read_keys", i)
		if _, err := key(canon.PathField(at, "key"), k.Key); err != nil {
			return err
		}
		if k.SealKey == "" {
			continue
		}
		at = canon.PathField(at, "seal_key")
		if _, err := names.SealKey(k.SealKey); err != nil {
			return canon.At(at, err)
		}
		if prev, dup := seen[k.SealKey]; dup {
			return refuseAt(at, ErrKey, "is the seal key of %s, and a seal key belongs to 1 device", prev)
		}
		seen[k.SealKey] = at
	}
	return nil
}

// sealsOpenNoKey refuses a seal key that is the point of a P-256 key of any field, so that no key both signs and opens
// seals. points is complete before this runs, so the refusal is the same whichever field comes first.
func sealsOpenNoKey(keys List[ReadKey], points map[string]string) error {
	for i, k := range keys.All() {
		if prev, dup := points[k.SealKey]; dup && k.SealKey != "" {
			return refuseAt(canon.PathField(canon.PathIndex("read_keys", i), "seal_key"), ErrKey, "is the point of the key at %s, and a key does not both sign and open seals", prev)
		}
	}
	return nil
}

func p256Point(k ssh.PublicKey) (string, bool) {
	if k.Type() != ssh.KeyAlgoECDSA256 && k.Type() != ssh.KeyAlgoSKECDSA256 {
		return "", false
	}
	c, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return "", false
	}
	pub, ok := c.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return "", false
	}
	p, err := pub.ECDH()
	if err != nil {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(p.Bytes()), true
}
