package agentdoc

import (
	"crypto/sha256"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// TokenInvite is an [Invite] or a [DeviceInvite] that a joiner trusts by the hash its token carries, and not by a
// signature. It is a type apart from [VerifiedInvite] so that bytes that nobody signed can never reach [VerifyJoin],
// [VerifyDeviceJoin] or [OpenInvite].
type TokenInvite struct{ doc inviteDoc }

// TokenAgentInvite reads raw as the agent invite whose SHA-256 is inviteHash: raw over [MaxInvite] bytes is
// [bundle.ErrLimit], a wrong hash is [bundle.ErrChain], and an invite that [DecodeInvite] refuses gets its refusal. A
// tenant or invite_id that is not the token's is [bundle.ErrScope], checked last, so Scope says the bytes are the token's
// invite and for another run.
func TokenAgentInvite(raw []byte, inviteHash [sha256.Size]byte, tenant, inviteID string) (TokenInvite, error) {
	return tokenInvite(raw, inviteHash, tenant, inviteID, MaxInvite, DecodeInvite)
}

// TokenDeviceInvite is [TokenAgentInvite] for a device invite, under [MaxDeviceInvite] and with [DecodeDeviceInvite]. Bytes
// of the other kind are refused by the decoder.
func TokenDeviceInvite(raw []byte, inviteHash [sha256.Size]byte, tenant, inviteID string) (TokenInvite, error) {
	return tokenInvite(raw, inviteHash, tenant, inviteID, MaxDeviceInvite, DecodeDeviceInvite)
}

// tokenInvite checks both kinds of invite in 1 order: the size before any work on the bytes, the hash, the decoder of
// the kind, and then the token's scope.
func tokenInvite[I inviteDoc](raw []byte, inviteHash [sha256.Size]byte, tenant, inviteID string, maxBytes int, decode func([]byte) (I, error)) (TokenInvite, error) {
	if len(raw) > maxBytes {
		return TokenInvite{}, refuse(bundle.ErrLimit, "the invite is %d bytes, and an invite is at most %d", len(raw), maxBytes)
	}
	if sha256.Sum256(raw) != inviteHash {
		return TokenInvite{}, refuse(bundle.ErrChain, "the bytes of the invite do not hash to the invite_hash of the token")
	}
	inv, err := decode(raw)
	if err != nil {
		return TokenInvite{}, err
	}
	if c := inv.core(); c.Tenant != tenant || c.InviteID != inviteID {
		return TokenInvite{}, refuse(bundle.ErrScope, "the invite is for tenant %s and invite %s, and the token's are others", quote(c.Tenant), quote(c.InviteID))
	}
	return TokenInvite{inv}, nil
}

// Invite returns the agent invite, and false for a device invite or the zero value.
func (t TokenInvite) Invite() (Invite, bool) { return docAs[Invite](t.doc) }

// DeviceInvite returns the device invite, and false for an agent invite or the zero value.
func (t TokenInvite) DeviceInvite() (DeviceInvite, bool) { return docAs[DeviceInvite](t.doc) }

// Flow is the pairing flow of the invite, and the empty Flow for the zero value.
func (t TokenInvite) Flow() Flow { return flowOf(t.doc) }

// CheckReveal is [VerifiedInvite.CheckReveal] for a joiner, which runs it on a reveal before it computes or shows a code.
// A device that the invite has no commitment for is [bundle.ErrScope], and a nonce that is not the committed one, a wrong
// length included, is [ErrCommit]; on either the joiner shows no code and stops.
func (t TokenInvite) CheckReveal(device string, nonce []byte) error {
	return checkReveal(t.doc, device, nonce)
}
