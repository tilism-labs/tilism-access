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

// MaxInvite is the largest invite, in bytes, and any wire cap of a call that carries an invite is made from this.
const MaxInvite = 4 << 10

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
	// entry of the seal in the seal's order. A reader that meets an invite without it refuses every reveal with
	// [bundle.ErrScope].
	Commits  canon.List[CommitEntry] `bundle:"commits,omitempty,max=16"`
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

type CommitEntry struct {
	Commit string `bundle:"commit"`
	Device string `bundle:"device"`
}

// DecodeInvite decodes raw as an invite and holds it to the rules of the format. It reads bytes that nobody has checked,
// so the coordinator calls [VerifyInvite], and the owner's tool calls this on the invite it has built.
func DecodeInvite(raw []byte) (Invite, error) {
	return canon.DecodeChecked(raw, inviteLimits, Invite.validate)
}

func (i Invite) validate() error {
	if err := validateIDs(i.Tenant, "invite_id", i.InviteID); err != nil {
		return err
	}
	if err := i.validateCommits(); err != nil {
		return err
	}
	if !policydoc.ValidAgentName(i.Agent) {
		return refuse(bundle.ErrName, "agent %s", quote(i.Agent))
	}
	if i.Expires <= i.TS || i.Expires-i.TS > MaxInviteLife {
		return invalid("expires %d is not 1 to %d seconds after ts %d", i.Expires, MaxInviteLife, i.TS)
	}
	k, err := i.PublicKey()
	if err != nil {
		return err
	}
	if k.Type() != ssh.KeyAlgoED25519 {
		return refuse(bundle.ErrKey, "invite_key is %s, and the key of an invite is ssh-ed25519", k.Type())
	}
	return nil
}

func (i Invite) validateCommits() error {
	for n, e := range i.Commits.All() {
		switch {
		case !names.ValidAccount(e.Device):
			return refuse(bundle.ErrName, "commit device %s", quote(e.Device))
		case !names.ValidHex32(e.Commit):
			return invalid("the commit of device %s is not 64 lower-case hex digits", quote(e.Device))
		case n > 0 && e.Device <= i.Commits.At(n-1).Device:
			return invalid("commit device %s is not after the device before it, so the commits are out of order or name it twice", quote(e.Device))
		}
	}
	return nil
}

func (i Invite) commitOf(device string) (string, bool) {
	for _, e := range i.Commits.All() {
		if e.Device == device {
			return e.Commit, true
		}
	}
	return "", false
}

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
func (i Invite) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(i.InviteKey) }

// VerifiedInvite is an [Invite] that [VerifyInvite] has checked. Only VerifyInvite makes one, so that [VerifyJoin], which
// takes the key that must sign a join from it, cannot be given an invite that a coordinator made.
type VerifiedInvite struct{ invite Invite }

func (v VerifiedInvite) Invite() Invite { return v.invite }

// CheckReveal holds the reveal that device sent to the commitment that the verified invite holds for it. A device that
// the invite has no commitment for is refused with [bundle.ErrScope], and a nonce that is not the committed one, a
// wrong length included, with [ErrCommit].
func (v VerifiedInvite) CheckReveal(device string, nonce []byte) error {
	want, ok := v.invite.commitOf(device)
	if !ok {
		return refuse(bundle.ErrScope, "the invite has no commitment for device %s", quote(device))
	}
	if len(nonce) != NonceSize {
		return refuse(ErrCommit, "the reveal is %d bytes, and a nonce is %d", len(nonce), NonceSize)
	}
	got, err := Commitment(FlowAgentInvite, v.invite.Tenant, v.invite.InviteID, nonce, nil)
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
	inv, _, err := sigdoc.Verify(ctx, v, admins, 1, docKind(NamespaceInvite, MaxInvite), payload, [][]byte{sig}, DecodeInvite)
	if err != nil {
		return VerifiedInvite{}, err
	}
	if inv.Tenant != tenant {
		return VerifiedInvite{}, refuse(bundle.ErrScope, "the invite is for tenant %s", quote(inv.Tenant))
	}
	return VerifiedInvite{inv}, nil
}
