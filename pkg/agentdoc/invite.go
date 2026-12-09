package agentdoc

import (
	"context"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// NamespaceInvite is the SSHSIG namespace of an invite. The signer is 1 admin key of the owner's policy, so the
// coordinator cannot make an invite of its own.
const NamespaceInvite = "tlmaccess-agent-invite"

// NamespaceDeviceInvite is the SSHSIG namespace of a device invite, whose signer is the inviting device's read key,
// verified under the read keys of the head. It is no other kind's, so a reader never takes an agent's bytes for a
// device's.
const NamespaceDeviceInvite = "tlmaccess-device-invite"

// MaxInvite is the largest invite, in bytes, and any wire cap of a call that carries an invite is made from this.
const MaxInvite = 4 << 10

// MaxDeviceInvite is the largest device invite, in bytes, which is [MaxInvite] because a label has the length of an
// agent's name.
const MaxDeviceInvite = MaxInvite

const MaxCommits = MaxSealRecipients

// inviteLimits are the caps on reading an invite. Depth 3 is the invite, its array of commits and an entry, and the 56
// values are the invite's object and its 7 fields, and 3 for each of the 16 entries.
var inviteLimits = canon.Limits{
	MaxBytes: MaxInvite, MaxDepth: 3, MaxKey: 10, MaxString: names.MaxKeyLine,
	MaxEntries: MaxCommits, MaxValues: 56, MaxHeld: 8 << 10,
}

// MaxInviteLife is the most seconds from an invite's ts to its expires, so that a join token that is never used stops
// opening a join after an hour, whatever the owner's tool wrote.
const MaxInviteLife = 3600

// Invite is the owner's statement that the holder of a join token may bring 1 new agent key to the coordinator, and the
// private half of InviteKey is in the token and nowhere else. Nothing in it is trusted until [VerifyInvite] has checked
// its signature and its tenant.
type Invite struct {
	Agent string `bundle:"agent"`
	// Commits are the commitments to the reveal nonces of the owner devices that the invite's seal goes to, 1 for each
	// entry of the seal in the seal's order. It is required, because an invite without it has no commitment for a
	// reveal to meet.
	Commits  canon.List[CommitEntry] `bundle:"commits,max=16"`
	Expires  uint64                  `bundle:"expires"`
	InviteID string                  `bundle:"invite_id"`
	// InviteKey is the key line of the public half of a fresh ssh-ed25519 key. [VerifyJoin] takes the key that must have
	// signed a join from here and from nowhere else.
	InviteKey string `bundle:"invite_key"`
	// Tenant is the tenant of the owner. Without it, a coordinator that serves 2 tenants could give the invite of one to
	// the other.
	Tenant string `bundle:"tenant"`
	TS     uint64 `bundle:"ts"`
}

// DeviceInvite is the inviting device's statement that the holder of a device token may bring 1 new owner device, an
// [Invite] with Label in place of Agent, signed in [NamespaceDeviceInvite]. Nothing in it is trusted until
// [VerifyDeviceInvite] has checked its signature and its tenant.
type DeviceInvite struct {
	// Commits are the commitments to the reveal nonces of the owner devices that the invite's seal goes to, as
	// [Invite.Commits] are, with the flow [FlowDeviceInvite].
	Commits  canon.List[CommitEntry] `bundle:"commits,max=16"`
	Expires  uint64                  `bundle:"expires"`
	InviteID string                  `bundle:"invite_id"`
	// InviteKey is the key line of the public half of a fresh ssh-ed25519 key. [VerifyDeviceJoin] takes the key that must
	// have signed a device join from here and from nowhere else.
	InviteKey string `bundle:"invite_key"`
	Label     string `bundle:"label"`
	Tenant    string `bundle:"tenant"`
	TS        uint64 `bundle:"ts"`
}

type CommitEntry struct {
	Commit string `bundle:"commit"`
	Device string `bundle:"device"`
}

type inviteCore struct {
	Commits   canon.List[CommitEntry]
	Expires   uint64
	InviteID  string
	InviteKey string
	Tenant    string
	TS        uint64
}

type inviteDoc interface {
	flow() Flow
	core() inviteCore
}

func (Invite) flow() Flow       { return FlowAgentInvite }
func (DeviceInvite) flow() Flow { return FlowDeviceInvite }

func (i Invite) core() inviteCore {
	return inviteCore{Commits: i.Commits, Expires: i.Expires, InviteID: i.InviteID, InviteKey: i.InviteKey, Tenant: i.Tenant, TS: i.TS}
}

func (i DeviceInvite) core() inviteCore {
	return inviteCore{Commits: i.Commits, Expires: i.Expires, InviteID: i.InviteID, InviteKey: i.InviteKey, Tenant: i.Tenant, TS: i.TS}
}

// DecodeInvite decodes raw as an invite and holds it to the rules of the format. It reads bytes that nobody has checked,
// so the coordinator calls [VerifyInvite], and the owner's tool calls this on the invite it has built.
func DecodeInvite(raw []byte) (Invite, error) {
	return canon.DecodeChecked(raw, inviteLimits, Invite.validate)
}

// DecodeDeviceInvite is [DecodeInvite] for a device invite, which has a label in place of an agent. A label outside the
// account name grammar is refused with [bundle.ErrName].
func DecodeDeviceInvite(raw []byte) (DeviceInvite, error) {
	return canon.DecodeChecked(raw, inviteLimits, DeviceInvite.validate)
}

func (i Invite) validate() error {
	if err := i.core().validate(); err != nil {
		return err
	}
	if !policydoc.ValidAgentName(i.Agent) {
		return refuse(bundle.ErrName, "agent %s", quote(i.Agent))
	}
	return nil
}

func (i DeviceInvite) validate() error {
	if err := i.core().validate(); err != nil {
		return err
	}
	if !names.ValidAccount(i.Label) {
		return refuse(bundle.ErrName, "label %s", quote(i.Label))
	}
	return nil
}

func (c inviteCore) validate() error {
	if err := validateIDs(c.Tenant, "invite_id", c.InviteID); err != nil {
		return err
	}
	if err := c.validateCommits(); err != nil {
		return err
	}
	if c.Expires <= c.TS || c.Expires-c.TS > MaxInviteLife {
		return invalid("expires %d is not 1 to %d seconds after ts %d", c.Expires, MaxInviteLife, c.TS)
	}
	k, err := c.PublicKey()
	if err != nil {
		return err
	}
	if !names.InviteKey.Allows(k) {
		return refuse(bundle.ErrKey, "invite_key is %s, and the key of an invite is %s", k.Type(), names.InviteKey.Wanted())
	}
	return nil
}

func (c inviteCore) validateCommits() error {
	if c.Commits.Len() == 0 {
		return invalid("commits is empty, and an invite commits to the reveal of at least 1 owner device")
	}
	for n, e := range c.Commits.All() {
		switch {
		case !names.ValidAccount(e.Device):
			return refuse(bundle.ErrName, "commit device %s", quote(e.Device))
		case !names.ValidHex32(e.Commit):
			return invalid("the commit of device %s is not 64 lower-case hex digits", quote(e.Device))
		case n > 0 && e.Device <= c.Commits.At(n-1).Device:
			return invalid("commit device %s is not after the device before it, so the commits are out of order or name it twice", quote(e.Device))
		}
	}
	return nil
}

func (c inviteCore) commitOf(device string) (string, bool) {
	for _, e := range c.Commits.All() {
		if e.Device == device {
			return e.Commit, true
		}
	}
	return "", false
}

func (c inviteCore) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(c.InviteKey) }

// validateIDs holds a tenant and a run's id to their grammars. field is the name that a refusal gives the id.
func validateIDs(tenant, field, runID string) error {
	switch {
	case !readauth.ValidTenant(tenant):
		return refuse(bundle.ErrName, "tenant %s", quote(tenant))
	case !names.ValidHex16(runID):
		return invalid("%s %s is not 32 lower-case hex digits", field, quote(runID))
	}
	return nil
}

// PublicKey parses the invite key. It fails only for an invite that [DecodeInvite] did not produce, or for the zero
// value, and the error wraps [bundle.ErrKey].
func (i Invite) PublicKey() (ssh.PublicKey, error) { return i.core().PublicKey() }

// PublicKey parses the invite key, which [VerifyDeviceJoin] takes as the key of the first signature. Its error wraps
// [bundle.ErrKey].
func (i DeviceInvite) PublicKey() (ssh.PublicKey, error) { return i.core().PublicKey() }

// VerifiedInvite is an [Invite] or a [DeviceInvite] that [VerifyInvite] or [VerifyDeviceInvite] has checked. Only they
// make one, so that [VerifyJoin] and [VerifyDeviceJoin], which take the key that must sign a join from it, cannot be
// given an invite that a coordinator made.
type VerifiedInvite struct {
	doc    inviteDoc
	signer ssh.PublicKey
}

// Signer returns the key that verified the invite, so that a caller that names the device behind it takes it from that key
// and from no second reading of the signature. It is nil for the zero value.
func (v VerifiedInvite) Signer() ssh.PublicKey { return v.signer }

// Invite returns the verified invite, and false for a device invite or the zero value, so that a caller that skips
// [VerifiedInvite.Flow] does not read an empty Agent.
func (v VerifiedInvite) Invite() (Invite, bool) { return docAs[Invite](v.doc) }

// DeviceInvite returns the verified device invite, and false for an agent invite or the zero value.
func (v VerifiedInvite) DeviceInvite() (DeviceInvite, bool) { return docAs[DeviceInvite](v.doc) }

// Flow is the pairing flow of the verified invite, and the empty Flow for the zero value.
func (v VerifiedInvite) Flow() Flow { return flowOf(v.doc) }

func (v VerifiedInvite) core() inviteCore { return coreOf(v.doc) }

// CheckReveal holds the reveal that device sent to the commitment that the verified invite holds for it. A device that the
// invite has no commitment for is refused with [bundle.ErrScope], and a nonce that is not the committed one, a wrong
// length included, with [ErrCommit].
func (v VerifiedInvite) CheckReveal(device string, nonce []byte) error {
	return checkReveal(v.doc, device, nonce)
}

func docAs[I inviteDoc](d inviteDoc) (I, bool) {
	i, ok := d.(I)
	return i, ok
}

func flowOf(d inviteDoc) Flow {
	if d == nil {
		return ""
	}
	return d.flow()
}

func coreOf(d inviteDoc) inviteCore {
	if d == nil {
		return inviteCore{}
	}
	return d.core()
}

// checkReveal is the 1 owner of the check of a reveal against the commitments of an invite, so that no 2 holders of an
// invite can hold a reveal to different rules. nil holds no commitment, so every device is refused with
// [bundle.ErrScope].
func checkReveal(d inviteDoc, device string, nonce []byte) error {
	c := coreOf(d)
	want, ok := c.commitOf(device)
	if !ok {
		return refuse(bundle.ErrScope, "the invite has no commitment for device %s", quote(device))
	}
	if len(nonce) != NonceSize {
		return refuse(ErrCommit, "the reveal is %d bytes, and a nonce is %d", len(nonce), NonceSize)
	}
	got, err := Commitment(flowOf(d), c.Tenant, c.InviteID, nonce, nil)
	if err != nil {
		return err
	}
	if got != want {
		return refuse(ErrCommit, "the reveal of device %s does not meet its commitment", quote(device))
	}
	return nil
}

// VerifyInvite checks that sig is a signature by 1 of admins over payload in [NamespaceInvite], and refuses an invite for
// a tenant other than tenant with [bundle.ErrScope]. It asks for 1 signature and not admin_threshold, because an invite
// only lets a key be proposed and the threshold-signed publish adds it.
func VerifyInvite(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, tenant string, payload, sig []byte) (VerifiedInvite, error) {
	return verifyInvite(ctx, v, admins, tenant, docKind(NamespaceInvite, MaxInvite), DecodeInvite, payload, sig)
}

// VerifyDeviceInvite is [VerifyInvite] for a device invite, in [NamespaceDeviceInvite] and under [MaxDeviceInvite]. keys
// are the read keys of the head that the verifying device has verified, since the inviting device's read key signs it.
func VerifyDeviceInvite(ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, tenant string, payload, sig []byte) (VerifiedInvite, error) {
	return verifyInvite(ctx, v, keys, tenant, docKind(NamespaceDeviceInvite, MaxDeviceInvite), DecodeDeviceInvite, payload, sig)
}

func verifyInvite[I inviteDoc](ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, tenant string, kind sigdoc.Kind, decode func([]byte) (I, error), payload, sig []byte) (VerifiedInvite, error) {
	inv, verified, err := sigdoc.Verify(ctx, v, keys, 1, kind, payload, [][]byte{sig}, decode)
	if err != nil {
		return VerifiedInvite{}, err
	}
	if got := inv.core().Tenant; got != tenant {
		return VerifiedInvite{}, refuse(bundle.ErrScope, "the invite is for tenant %s", quote(got))
	}
	return VerifiedInvite{doc: inv, signer: verified.Key()}, nil
}
