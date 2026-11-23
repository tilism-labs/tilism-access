package agentdoc

import (
	"context"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// NamespaceJoin is the SSHSIG namespace of a join. Both signatures of a join are in it.
const NamespaceJoin = "tlmaccess-agent-join"

// MaxJoin is the largest join, in bytes, and the wire cap of the object of a JoinInvite.
const MaxJoin = 2 << 10

// Join is what a new agent says to bring its key to an open invite. It carries 2 detached signatures, the invite key's
// and AgentKey's own, and nothing in it is trusted until [VerifyJoin] has checked both against the stored invite.
type Join struct {
	// AgentKey is the key line of the agent's new public key, with no comment, since the joiner picks a comment and the
	// owner's device may show it.
	AgentKey string `bundle:"agent_key"`
	InviteID string `bundle:"invite_id"`
	Tenant   string `bundle:"tenant"`
	TS       uint64 `bundle:"ts"`
}

// DecodeJoin decodes raw as a join and holds it to the rules of the format. It reads unchecked bytes, so the
// coordinator and the owner's device call [VerifyJoin].
func DecodeJoin(raw []byte) (Join, error) {
	return canon.DecodeChecked(raw, limits(MaxJoin, names.MaxKeyLine, 5), Join.validate)
}

func (j Join) validate() error {
	if err := validateIDs(j.Tenant, "invite_id", j.InviteID); err != nil {
		return err
	}
	if _, err := j.PublicKey(); err != nil {
		return err
	}
	// PublicKey held the line to 1 spelling, which has 1 space between the type and the key and another only before a comment.
	if strings.Count(j.AgentKey, " ") > 1 {
		return refuse(bundle.ErrKey, "agent_key %s has a comment, and the key of an agent has none", quote(j.AgentKey))
	}
	return nil
}

// PublicKey parses the agent key, which the second signature of a join is verified under. It fails only for a join that
// [DecodeJoin] did not produce, and the error wraps [bundle.ErrKey].
func (j Join) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(j.AgentKey) }

// VerifyJoin checks that sigs hold a signature over payload in [NamespaceJoin] by inv's invite key, never by a key from
// payload, and another by a distinct agent_key, since a join the token alone could sign proves nothing. A join for
// another tenant or invite_id is refused with [bundle.ErrScope]. The invite key's signature is checked first, because
// payload may be read only after a trusted signature covers it.
func VerifyJoin(ctx context.Context, v sigdoc.Verifier, verified VerifiedInvite, payload []byte, sigs [][]byte) (Join, error) {
	inv := verified.invite
	inviteKey, err := inv.PublicKey()
	if err != nil {
		return Join{}, err
	}
	j, signed, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{inviteKey}, 1, docKind(NamespaceJoin, MaxJoin), payload, sigs, DecodeJoin)
	if err != nil {
		return Join{}, err
	}
	if j.Tenant != inv.Tenant || j.InviteID != inv.InviteID {
		return Join{}, refuse(bundle.ErrScope, "the join is for tenant %s and invite %s", quote(j.Tenant), quote(j.InviteID))
	}
	agentKey, err := j.PublicKey()
	if err != nil {
		return Join{}, err
	}
	j, _, err = sigdoc.Verify(ctx, v, []ssh.PublicKey{inviteKey, agentKey}, 2, docKind(NamespaceJoin, MaxJoin), signed.Message(), sigs, DecodeJoin)
	return j, err
}
