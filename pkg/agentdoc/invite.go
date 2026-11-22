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
const MaxInvite = 2 << 10

// MaxInviteLife is the most seconds from an invite's ts to its expires, so that a join token that is never used stops
// opening a join after an hour, whatever the owner's tool wrote.
const MaxInviteLife = 3600

// Invite is the owner's statement that the holder of a join token may bring 1 new agent key to the coordinator, and the
// private half of InviteKey is in the token and nowhere else. Nothing in it is trusted until [VerifyInvite] has checked
// its signature and its tenant.
type Invite struct {
	Agent    string `bundle:"agent"`
	Expires  uint64 `bundle:"expires"`
	InviteID string `bundle:"invite_id"`
	// InviteKey is the key line of the public half of a fresh ssh-ed25519 key. [VerifyJoin] takes the key that must have
	// signed a join from here and from nowhere else.
	InviteKey string `bundle:"invite_key"`
	// Tenant is the tenant of the owner. Without it, a coordinator that serves 2 tenants could give the invite of one to
	// the other.
	Tenant string `bundle:"tenant"`
	TS     uint64 `bundle:"ts"`
}

// DecodeInvite decodes raw as an invite and holds it to the rules of the format. It reads bytes that nobody has checked,
// so the coordinator calls [VerifyInvite], and the owner's tool calls this on the invite it has built.
func DecodeInvite(raw []byte) (Invite, error) {
	return canon.DecodeChecked(raw, limits(MaxInvite, names.MaxKeyLine, 7), Invite.validate)
}

func (i Invite) validate() error {
	if err := validateIDs(i.Tenant, i.InviteID); err != nil {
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

func validateIDs(tenant, inviteID string) error {
	switch {
	case !readauth.ValidTenant(tenant):
		return refuse(bundle.ErrName, "tenant %s", quote(tenant))
	case !names.ValidHex16(inviteID):
		return invalid("invite_id %s is not 32 lower-case hex digits", quote(inviteID))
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
