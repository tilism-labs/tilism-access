package agentdoc

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// SealInfo is the HPKE info of every entry of a seal, its domain-separation label, so that no namespace or other label
// takes it. A later suite is a new label, so a seal has no suite field.
const SealInfo = "tlmaccess-invite-seal-v1"

// The suite is RFC 9180's base mode with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. The KEM is P-256
// and not X25519 because a TPM and the Secure Enclave hold P-256 keys, so such a key opens a seal without leaving its
// hardware.
var (
	sealKDF  = hpke.HKDFSHA256()
	sealAEAD = hpke.ChaCha20Poly1305()
)

// sealTo seals nonce to r's seal key with aad as the associated data, and returns the entry's sealed: HPKE's
// encapsulated key and then the ciphertext, in base64.
func sealTo(r sealRecipient, aad sealAAD, nonce []byte) (string, error) {
	pub, err := names.SealKey(r.Key)
	if err != nil {
		return "", err
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return "", err
	}
	data, err := canon.Encode(&aad)
	if err != nil {
		return "", err
	}
	enc, sender, err := hpke.NewSender(pk, sealKDF, sealAEAD, []byte(SealInfo))
	if err != nil {
		return "", err
	}
	ct, err := sender.Seal(data, nonce)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append(enc, ct...)), nil
}

// openFrom refuses an encapsulated key that is no P-256 point and a ciphertext that does not open with [ErrSeal],
// because only the sealer chose them. The encapsulated key is checked first so that a failure of key's own exchange,
// such as a TPM that is busy, stays the device's fault and is not taken for an attack.
func openFrom(sealed string, key ecdh.KeyExchanger, aad sealAAD) ([]byte, error) {
	raw, err := decodeSealed(sealed)
	if err != nil {
		return nil, refuse(ErrSeal, "the entry is not the base64 of %d bytes", sealedBytes)
	}
	enc, ct := raw[:encBytes], raw[encBytes:]
	if _, err := ecdh.P256().NewPublicKey(enc); err != nil {
		return nil, refuse(ErrSeal, "the encapsulated key is no P-256 point")
	}
	priv, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return nil, err
	}
	data, err := canon.Encode(&aad)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(enc, priv, sealKDF, sealAEAD, []byte(SealInfo))
	if err != nil {
		return nil, fmt.Errorf("agentdoc: the device's seal key: %w", err)
	}
	nonce, err := r.Open(data, ct)
	if err != nil {
		return nil, refuse(ErrSeal, "the entry does not open under this device's seal key")
	}
	return nonce, nil
}
