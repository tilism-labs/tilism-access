package agentdoc

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// MaxSeal is the largest seal, in bytes, and the wire cap of a call that carries a seal.
const MaxSeal = 8 << 10

// MaxSealRecipients is the most entries of a seal, 1 for each read key that a policy may hold.
const MaxSealRecipients = 16

// sealedBytes is an entry's HPKE output: the encapsulated key, an uncompressed P-256 point of 65 bytes, then the
// ciphertext of the 32-byte nonce and the 16-byte tag of ChaCha20-Poly1305.
const (
	encBytes    = 65
	sealedBytes = encBytes + NonceSize + 16
)

// sealLimits are the caps on reading a seal. Depth 3 is the seal, its array of entries and an entry, and the 69 values
// are the seal's object and its 4 fields, and 4 for each of the 16 entries.
var sealLimits = canon.Limits{
	MaxBytes: MaxSeal, MaxDepth: 3, MaxKey: 10, MaxString: base64.StdEncoding.EncodedLen(sealedBytes),
	MaxEntries: MaxSealRecipients, MaxValues: 69, MaxHeld: 16 << 10,
}

// ErrSeal is a seal entry that does not open under the opener's key, or a nonce that misses its device's commitment in
// the invite. Neither is a typo, so the owner's device cancels the invite and never asks for the code.
var ErrSeal = errors.New("agentdoc: the sealed reveal nonce does not open to the invite's commitment")

// Seal is the reveal nonce E of each owner device of 1 policy head, sealed to that device. It is not signed:
// [OpenInvite] checks the E it opens against the verified invite's commitment, which nobody can meet without the E.
type Seal struct {
	InviteID string `bundle:"invite_id"`
	// Recipients are the entries, 1 for each read key of the head that has a seal key, in ascending order of Device.
	Recipients canon.List[SealEntry] `bundle:"recipients,max=16"`
	Tenant     string                `bundle:"tenant"`
	// Version is the version of the head whose read keys gave the recipients, so that an opener whose head differs
	// knows whether to fetch a newer one.
	Version uint64 `bundle:"version"`
}

// SealEntry is the E of 1 device, sealed to it. Device and Key are the device and the seal key of a read key, and Sealed is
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
// entry to hide that it can open its E.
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
	if err := validateIDs(s.Tenant, "invite_id", s.InviteID); err != nil {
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

// SealInvite draws a fresh reveal nonce E for every read key of head that has a seal key, seals each to its key, and
// returns inv with Commits set to each E's commitment and the seal's canonical bytes. Each call seals with fresh
// randomness, so a retry of CreateInvite resends the first call's bytes: the coordinator refuses other seal bytes for an
// invite that it holds.
func SealInvite(inv Invite, head policydoc.Doc) (Invite, []byte, error) {
	commits, raw, err := sealInvite(inv, head)
	if err != nil {
		return Invite{}, nil, err
	}
	inv.Commits = commits
	return inv, raw, nil
}

// SealDeviceInvite is [SealInvite] for a device invite, whose commitments are of the flow [FlowDeviceInvite]. head is the
// head that the inviting device writes into the device token, so that the seal's version is the token's.
func SealDeviceInvite(inv DeviceInvite, head policydoc.Doc) (DeviceInvite, []byte, error) {
	commits, raw, err := sealInvite(inv, head)
	if err != nil {
		return DeviceInvite{}, nil, err
	}
	inv.Commits = commits
	return inv, raw, nil
}

func sealInvite(inv inviteDoc, head policydoc.Doc) (canon.List[CommitEntry], []byte, error) {
	c, flow := inv.core(), inv.flow()
	to := recipientsOf(head)
	entries := make([]SealEntry, len(to))
	commits := make([]CommitEntry, len(to))
	for i, r := range to {
		nonce := make([]byte, NonceSize)
		_, _ = rand.Read(nonce)
		commit, err := Commitment(flow, c.Tenant, c.InviteID, nonce, nil)
		if err != nil {
			return canon.List[CommitEntry]{}, nil, err
		}
		sealed, err := sealTo(r, sealData(c, head.Version, to, r.Device), nonce)
		clear(nonce)
		if err != nil {
			return canon.List[CommitEntry]{}, nil, err
		}
		entries[i] = SealEntry{Device: r.Device, Key: r.Key, Sealed: sealed}
		commits[i] = CommitEntry{Commit: commit, Device: r.Device}
	}
	raw, err := canon.Encode(&Seal{InviteID: c.InviteID, Recipients: canon.NewList(entries...), Tenant: c.Tenant, Version: head.Version})
	if err != nil {
		return canon.List[CommitEntry]{}, nil, err
	}
	if _, err := DecodeSeal(raw); err != nil {
		return canon.List[CommitEntry]{}, nil, err
	}
	return canon.NewList(commits...), raw, nil
}

// OpenInvite is [OpenInviteWith] with key's public half and the entry opened by HPKE under key, so its inputs and
// refusals are that function's. key is opaque, so a seal key held in a TPM or the Secure Enclave opens without leaving
// it, and it must be a P-256 key.
func OpenInvite(verified VerifiedInvite, head policydoc.Doc, device string, key ecdh.KeyExchanger, raw []byte) ([]byte, error) {
	open := func(sealed, data []byte) ([]byte, error) { return openFrom(sealed, key, data) }
	return OpenInviteWith(verified, head, device, key.PublicKey(), open, raw)
}

// OpenInviteWith opens device's own entry of raw through open, for a seal key that no key exchange reaches, and returns the reveal nonce E; open is never called for a seal that fails an
// earlier check. open MUST return [ErrSeal] for an entry that does not open, and MUST wrap a fault of its own in an error that is no [ErrSeal]. Only [ErrSeal] makes the caller cancel
// the invite.
func OpenInviteWith(verified VerifiedInvite, head policydoc.Doc, device string, key *ecdh.PublicKey, open func(sealed, data []byte) ([]byte, error), raw []byte) ([]byte, error) {
	if open == nil {
		return nil, invalid("the opening of the entry is a function, and none was given")
	}
	inv := verified.core()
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
	if key == nil || key.Curve() != ecdh.P256() {
		return nil, refuse(bundle.ErrKey, "the seal key of an owner device is a P-256 key")
	}
	own := sealRecipient{Device: device, Key: base64.StdEncoding.EncodeToString(key.Bytes())}
	i := slices.Index(to, own)
	if i < 0 {
		return nil, refuse(bundle.ErrScope, "the seal has no entry for device %s under its seal key", quote(device))
	}
	if _, ok := inv.commitOf(device); !ok {
		return nil, refuse(bundle.ErrScope, "the invite has no commitment for device %s", quote(device))
	}
	sealed, err := decodeSealed(s.Recipients.At(i).Sealed)
	if err != nil {
		return nil, refuse(ErrSeal, "the entry is not the base64 of %d bytes", sealedBytes)
	}
	aad := sealData(inv, s.Version, to, device)
	data, err := canon.Encode(&aad)
	if err != nil {
		return nil, err
	}
	nonce, err := open(sealed, data)
	if err != nil {
		return nil, err
	}
	if err := verified.CheckReveal(device, nonce); err != nil {
		if errors.Is(err, ErrCommit) {
			return nil, refuse(ErrSeal, "the entry of device %s opens to a nonce that misses its commitment", quote(device))
		}
		return nil, err
	}
	return nonce, nil
}

// OpenOwnEntry decodes raw, finds the 1 entry under key's public half, and opens it with the associated data built from
// that entry's device, the seal and inviteKey. It checks nothing against a head or an invite, and more or fewer than 1
// entry under the key is [bundle.ErrScope].
func OpenOwnEntry(raw []byte, key ecdh.KeyExchanger, inviteKey string) ([]byte, error) {
	s, err := DecodeSeal(raw)
	if err != nil {
		return nil, err
	}
	own := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	to := make([]sealRecipient, 0, s.Recipients.Len())
	at := -1
	for i, e := range s.Recipients.All() {
		to = append(to, sealRecipient{Device: e.Device, Key: e.Key})
		if e.Key == own {
			if at >= 0 {
				return nil, refuse(bundle.ErrScope, "the seal has 2 entries under this seal key")
			}
			at = i
		}
	}
	if at < 0 {
		return nil, refuse(bundle.ErrScope, "the seal has no entry under this seal key")
	}
	sealed, err := decodeSealed(s.Recipients.At(at).Sealed)
	if err != nil {
		return nil, refuse(ErrSeal, "the entry is not the base64 of %d bytes", sealedBytes)
	}
	core := inviteCore{Tenant: s.Tenant, InviteID: s.InviteID, InviteKey: inviteKey}
	data, err := canon.Encode(new(sealData(core, s.Version, to, to[at].Device)))
	if err != nil {
		return nil, err
	}
	return openFrom(sealed, key, data)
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

func sealData(inv inviteCore, version uint64, to []sealRecipient, device string) sealAAD {
	return sealAAD{Device: device, InviteID: inv.InviteID, InviteKey: inv.InviteKey, Recipients: canon.NewList(to...), Tenant: inv.Tenant, Version: version}
}
