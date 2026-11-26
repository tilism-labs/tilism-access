package signertest

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// SealKeyEnv is the private half of the seal key that `open-seal` opens with, and empty means the helper answers `unknown
// command`. `seal-pub` answers [SealPubEnv] and not this key's public half, so a test can give a helper whose answer has
// moved from its key.
const SealKeyEnv = "TILISM_SIGNERTEST_SEAL_KEY"

// SealKeySetting is k as [SealKeyEnv] holds it: the hexadecimal of its scalar.
func SealKeySetting(k *ecdh.PrivateKey) string { return hex.EncodeToString(k.Bytes()) }

// Each fault of `open-seal` comes after the framing check, where a real helper's prompt would be.
const (
	// FaultOpenSealFail makes `open-seal` fail as [FaultFail] makes `sign` fail, with no answer of the protocol's.
	FaultOpenSealFail = "open-seal-fail"
	// FaultOpenSealGarbage makes `open-seal` exit 0 with a line that is not `nonce` and the base64 of 32 bytes.
	FaultOpenSealGarbage = "open-seal-garbage"
	// FaultOpenSealOtherNonce makes `open-seal` open its entry and answer another 32 bytes than the entry opened to, which
	// misses the invite's commitment.
	FaultOpenSealOtherNonce = "open-seal-other-nonce"
)

const (
	openSealCmd = "open-seal"
	// OpenSealFraming is what `open-seal` answers to a request that is not its 2 chunks under their caps.
	OpenSealFraming = "bad open-seal framing"
	OpenSealRefused = "refusing to open this seal: "
	// maxKeyLine and MaxOpenSeal are the caps of `open-seal`: a key line of 1,024 bytes, and a request of 2 length
	// prefixes, a seal at its cap and that key line, which is 9,224 bytes.
	maxKeyLine  = 1024
	MaxOpenSeal = 2*4 + agentdoc.MaxSeal + maxKeyLine
	// encapsulatedKey is the length of an entry's encapsulated key, an uncompressed P-256 point, which its ciphertext follows.
	encapsulatedKey = 65
)

// sealAAD and sealRecipient are the associated data of 1 entry, built from the construction and not taken from pkg/agentdoc,
// so that a test that opens through this helper holds tilism's sealer to the construction that a helper reads.
type sealAAD struct {
	Device     string                    `bundle:"device"`
	InviteID   string                    `bundle:"invite_id"`
	InviteKey  string                    `bundle:"invite_key"`
	Recipients canon.List[sealRecipient] `bundle:"recipients"`
	Tenant     string                    `bundle:"tenant"`
	Version    uint64                    `bundle:"version"`
}

type sealRecipient struct {
	Device string `bundle:"device"`
	Key    string `bundle:"key"`
}

// openSeal is `open-seal`. A seal that does not decode is refused with the decoder's words after [OpenSealRefused], where a
// real helper names the reason, because tilism refuses such a seal before it calls.
func openSeal(fault string, in io.Reader, out, errw io.Writer) int {
	setting := os.Getenv(SealKeyEnv)
	if setting == "" {
		return answer(errw, "unknown command "+openSealCmd, 2)
	}
	priv, err := sealKeyOf(setting)
	if err != nil {
		return answer(errw, err.Error(), 1)
	}
	data, err := io.ReadAll(io.LimitReader(in, MaxOpenSeal+1))
	if err != nil {
		return answer(errw, "reading stdin: "+err.Error(), 1)
	}
	chunks, err := unframe(data)
	if err != nil || len(data) > MaxOpenSeal || len(chunks) != 2 || len(chunks[0]) > agentdoc.MaxSeal || len(chunks[1]) > maxKeyLine {
		return answer(errw, OpenSealFraming, 1)
	}
	switch fault {
	case FaultOpenSealFail:
		return failAfterPrompt(errw)
	case FaultOpenSealGarbage:
		_, _ = fmt.Fprintln(out, "nonce of no base64")
		return 0
	}
	nonce, reason := openEntry(priv, chunks[0], string(chunks[1]))
	if reason != "" {
		return answer(errw, OpenSealRefused+reason, 1)
	}
	defer clear(nonce)
	if fault == FaultOpenSealOtherNonce && len(nonce) > 0 {
		nonce[0] ^= 1
	}
	_, _ = fmt.Fprintln(out, "nonce "+base64.StdEncoding.EncodeToString(nonce))
	return 0
}

// openEntry returns the nonce that the 1 entry of raw opens to under priv's public half, or the reason of the step that
// refuses.
func openEntry(priv *ecdh.PrivateKey, raw []byte, inviteKey string) ([]byte, string) {
	s, err := agentdoc.DecodeSeal(raw)
	if err != nil {
		return nil, err.Error()
	}
	own := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	to := make([]sealRecipient, 0, s.Recipients.Len())
	var entry agentdoc.SealEntry
	n := 0
	for _, e := range s.Recipients.All() {
		to = append(to, sealRecipient{Device: e.Device, Key: e.Key})
		if e.Key == own {
			entry, n = e, n+1
		}
	}
	if n != 1 {
		return nil, "Scope"
	}
	aad, err := canon.Encode(&sealAAD{Device: entry.Device, InviteID: s.InviteID, InviteKey: inviteKey, Recipients: canon.NewList(to...), Tenant: s.Tenant, Version: s.Version})
	if err != nil {
		return nil, err.Error()
	}
	nonce, err := hpkeOpen(priv, entry.Sealed, aad)
	if err != nil {
		return nil, "Seal"
	}
	return nonce, ""
}

// hpkeOpen opens sealed, an entry's encapsulated key and ciphertext in base64, under priv with aad: base mode, DHKEM(P-256,
// HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 and the info [agentdoc.SealInfo].
func hpkeOpen(priv *ecdh.PrivateKey, sealed string, aad []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < encapsulatedKey {
		return nil, errors.New("signertest: the entry is not an encapsulated key and a ciphertext")
	}
	key, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	r, err := hpke.NewRecipient(raw[:encapsulatedKey], key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(agentdoc.SealInfo))
	if err != nil {
		return nil, err
	}
	return r.Open(aad, raw[encapsulatedKey:])
}

func sealKeyOf(setting string) (*ecdh.PrivateKey, error) {
	raw, err := hex.DecodeString(setting)
	if err != nil {
		return nil, fmt.Errorf("signertest: %s is not hexadecimal: %w", SealKeyEnv, err)
	}
	k, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("signertest: %s: %w", SealKeyEnv, err)
	}
	return k, nil
}
