package agentdoc

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// MaxSeal is the largest sealed invite secret, in bytes, and the wire cap of a call that carries a seal.
const MaxSeal = 8 << 10

// MaxSealRecipients is the most entries of a seal, 1 for each read key that a policy may hold.
const MaxSealRecipients = 16

// sealedBytes is an entry's HPKE output: the encapsulated key, an uncompressed P-256 point of 65 bytes, then the
// ciphertext of the 32-byte seed and the 16-byte tag of ChaCha20-Poly1305.
const (
	encBytes    = 65
	sealedBytes = encBytes + ed25519.SeedSize + 16
)

// sealLimits are the caps on reading a seal. Depth 3 is the seal, its array of entries and an entry, and the 69 values
// are the seal's object and its 4 fields, and 4 for each of the 16 entries.
var sealLimits = canon.Limits{
	MaxBytes: MaxSeal, MaxDepth: 3, MaxKey: 10, MaxString: base64.StdEncoding.EncodedLen(sealedBytes),
	MaxEntries: MaxSealRecipients, MaxValues: 69, MaxHeld: 16 << 10,
}

// ErrSeal is a seal entry that does not open under the opener's key, or opens to a secret whose public key is not the
// invite key. Neither is a typo, so the owner's device cancels the invite and never asks for the code.
var ErrSeal = errors.New("agentdoc: the sealed invite secret does not open to the invite key")

// Seal is an invite's secret, the private seed of the invite key, sealed to each owner device of 1 policy head. It is
// not signed: [OpenInvite] checks that the seed it opens is the verified invite key's seed, which nobody can seal
// without holding it.
type Seal struct {
	InviteID string `bundle:"invite_id"`
	// Recipients are the entries, 1 for each read key of the head that has a seal key, in ascending order of Device.
	Recipients canon.List[SealEntry] `bundle:"recipients,max=16"`
	Tenant     string                `bundle:"tenant"`
	// Version is the version of the head whose read keys gave the recipients, so that an opener whose head differs
	// knows whether to fetch a newer one.
	Version uint64 `bundle:"version"`
}

// SealEntry is the seed sealed to 1 device. Device and Key are the device and the seal key of a read key, and Sealed is
// HPKE's encapsulated key and ciphertext, in standard padded base64.
type SealEntry struct {
	Device string `bundle:"device"`
	Key    string `bundle:"key"`
	Sealed string `bundle:"sealed"`
}

// sealRecipient is an entry without its ciphertext, which is what a head and a seal must agree on, and what the
// associated data of every entry lists.
type sealRecipient struct {
	Device string `bundle:"device"`
	Key    string `bundle:"key"`
}

// sealAAD is the associated data of 1 entry, so that it opens only for its own device, invite, invite key, tenant and
// head version, and only beside its list of recipients. The list stops a coordinator from dropping a removed device's
// entry to hide that it can open the seed.
type sealAAD struct {
	Device     string                    `bundle:"device"`
	InviteID   string                    `bundle:"invite_id"`
	InviteKey  string                    `bundle:"invite_key"`
	Recipients canon.List[sealRecipient] `bundle:"recipients"`
	Tenant     string                    `bundle:"tenant"`
	Version    uint64                    `bundle:"version"`
}

// DecodeSeal decodes raw as a seal and holds it to the rules of the format. The coordinator calls it on the seal of a
// CreateInvite, and [OpenInvite] calls it first.
func DecodeSeal(raw []byte) (Seal, error) {
	return canon.DecodeChecked(raw, sealLimits, Seal.validate)
}

func (s Seal) validate() error {
	if err := validateIDs(s.Tenant, s.InviteID); err != nil {
		return err
	}
	switch {
	case s.Version == 0:
		return invalid("version 0, and a policy's first version is 1")
	case s.Recipients.Len() == 0:
		return invalid("the seal has no recipients")
	}
	for i, e := range s.Recipients.All() {
		switch {
		case !names.ValidAccount(e.Device):
			return refuse(bundle.ErrName, "device %s", quote(e.Device))
		case i > 0 && e.Device <= s.Recipients.At(i-1).Device:
			return invalid("device %s is not after the device before it, so the recipients are out of order or name it twice", quote(e.Device))
		}
		if _, err := names.SealKey(e.Key); err != nil {
			return err
		}
		if _, err := decodeSealed(e.Sealed); err != nil {
			return invalid("the sealed of device %s is not the standard base64 of %d bytes", quote(e.Device), sealedBytes)
		}
	}
	return nil
}

var errSealedSpelling = errors.New("agentdoc: not the standard base64 of a sealed entry")

func decodeSealed(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != sealedBytes || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errSealedSpelling
	}
	return raw, nil
}

// SealInvite seals seed to every read key of head that has a seal key and returns the seal's canonical bytes, read back
// as [DecodeSeal] reads them. Each call seals with fresh randomness, so a retry of CreateInvite resends the first
// call's bytes: the coordinator refuses other seal bytes for an invite that it holds.
func SealInvite(inv Invite, head policydoc.Doc, seed []byte) ([]byte, error) {
	if err := seedIsInviteKeys(inv, seed); err != nil {
		return nil, err
	}
	return sealSeed(inv, head, seed)
}

// sealSeed is [SealInvite] without the check of seed, which a test skips to seal a seed that is not the invite key's.
func sealSeed(inv Invite, head policydoc.Doc, seed []byte) ([]byte, error) {
	to := recipientsOf(head)
	entries := make([]SealEntry, len(to))
	for i, r := range to {
		sealed, err := sealTo(r, sealData(inv, head.Version, to, r.Device), seed)
		if err != nil {
			return nil, err
		}
		entries[i] = SealEntry{Device: r.Device, Key: r.Key, Sealed: sealed}
	}
	raw, err := canon.Encode(&Seal{InviteID: inv.InviteID, Recipients: canon.NewList(entries...), Tenant: inv.Tenant, Version: head.Version})
	if err != nil {
		return nil, err
	}
	if _, err := DecodeSeal(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// OpenInvite opens the entry of raw that is sealed to device under key, the device's private seal key, and returns the
// invite's secret, which the caller holds only in memory. key is opaque and must be a P-256 key. Only [ErrSeal] tells of
// an attack or a bug, so it is the only refusal after which the caller cancels the invite.
func OpenInvite(verified VerifiedInvite, head policydoc.Doc, device string, key ecdh.KeyExchanger, raw []byte) ([]byte, error) {
	inv := verified.invite
	s, err := DecodeSeal(raw)
	if err != nil {
		return nil, err
	}
	if s.Tenant != inv.Tenant || s.InviteID != inv.InviteID {
		return nil, refuse(bundle.ErrScope, "the seal is for tenant %s and invite %s", quote(s.Tenant), quote(s.InviteID))
	}
	to := make([]sealRecipient, 0, s.Recipients.Len())
	for _, e := range s.Recipients.All() {
		to = append(to, sealRecipient{Device: e.Device, Key: e.Key})
	}
	if !slices.Equal(to, recipientsOf(head)) {
		return nil, refuse(bundle.ErrChain, "the recipients of the seal, of version %d, are not the seal keys of the head at version %d", s.Version, head.Version)
	}
	if key.Curve() != ecdh.P256() {
		return nil, refuse(bundle.ErrKey, "the seal key of an owner device is a P-256 key")
	}
	own := sealRecipient{Device: device, Key: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}
	i := slices.Index(to, own)
	if i < 0 {
		return nil, refuse(bundle.ErrScope, "the seal has no entry for device %s under its seal key", quote(device))
	}
	seed, err := openFrom(s.Recipients.At(i).Sealed, key, sealData(inv, s.Version, to, device))
	if err != nil {
		return nil, err
	}
	if err := seedIsInviteKeys(inv, seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// recipientsOf returns every read key of head that has a seal key, in ascending order of device, which is the order of a
// seal.
func recipientsOf(head policydoc.Doc) []sealRecipient {
	var out []sealRecipient
	for _, k := range head.ReadKeys.All() {
		if k.SealKey != "" {
			out = append(out, sealRecipient{Device: k.Device, Key: k.SealKey})
		}
	}
	slices.SortFunc(out, func(a, b sealRecipient) int { return strings.Compare(a.Device, b.Device) })
	return out
}

func sealData(inv Invite, version uint64, to []sealRecipient, device string) sealAAD {
	return sealAAD{Device: device, InviteID: inv.InviteID, InviteKey: inv.InviteKey, Recipients: canon.NewList(to...), Tenant: inv.Tenant, Version: version}
}

// seedIsInviteKeys refuses a seed whose ed25519 public key is not inv's invite key with [ErrSeal].
func seedIsInviteKeys(inv Invite, seed []byte) error {
	want, err := inv.PublicKey()
	if err != nil {
		return err
	}
	if len(seed) == ed25519.SeedSize {
		got, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
		if err == nil && bytes.Equal(got.Marshal(), want.Marshal()) {
			return nil
		}
	}
	return refuse(ErrSeal, "the secret is not the seed of the invite key")
}
