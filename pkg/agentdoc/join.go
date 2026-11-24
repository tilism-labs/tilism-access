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
	_, err := parseBareKey("agent_key", j.AgentKey)
	return err
}

// parseBareKey parses line, the value of field, as exactly 1 public key with no comment. A refusal wraps
// [bundle.ErrKey].
func parseBareKey(field, line string) (ssh.PublicKey, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return nil, err
	}
	// KeyLine held the line to 1 spelling, which has 1 space between the type and the key and another only before a comment.
	if strings.Count(line, " ") > 1 {
		return nil, refuse(bundle.ErrKey, "%s %s has a comment, and the key of a join has none", field, quote(line))
	}
	return k, nil
}

// PublicKey parses the agent key, which the second signature of a join is verified under. It fails only for a join that
// [DecodeJoin] did not produce, and the error wraps [bundle.ErrKey].
func (j Join) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(j.AgentKey) }

func (j Join) scope() (tenant, inviteID string) { return j.Tenant, j.InviteID }

type joinDoc interface {
	scope() (tenant, inviteID string)
	PublicKey() (ssh.PublicKey, error)
}

type joinKind struct {
	flow Flow
	doc  sigdoc.Kind
}

var (
	agentJoin  = joinKind{FlowAgentInvite, docKind(NamespaceJoin, MaxJoin)}
	deviceJoin = joinKind{FlowDeviceInvite, docKind(NamespaceDeviceJoin, MaxDeviceJoin)}
)

// VerifyJoin checks that sigs hold a signature over payload in [NamespaceJoin] by verified's invite key, never by a key
// from payload, and another by a distinct agent_key, since a join the token alone could sign proves nothing. A join for
// another tenant or invite_id, or against a device-flow [VerifiedInvite], is refused with [bundle.ErrScope]. The invite
// key's signature is checked first, because payload may be read only after a trusted signature covers it.
func VerifyJoin(ctx context.Context, v sigdoc.Verifier, verified VerifiedInvite, payload []byte, sigs [][]byte) (Join, error) {
	return verifyJoin(ctx, v, verified, agentJoin, DecodeJoin, payload, sigs)
}

func verifyJoin[J joinDoc](ctx context.Context, v sigdoc.Verifier, verified VerifiedInvite, kind joinKind, decode func([]byte) (J, error), payload []byte, sigs [][]byte) (J, error) {
	var none J
	inv := verified.core()
	inviteKey, err := inv.PublicKey()
	if err != nil {
		return none, err
	}
	if got := verified.Flow(); got != kind.flow {
		return none, refuse(bundle.ErrScope, "the invite is of the flow %s, and the join is for %s", quote(string(got)), quote(string(kind.flow)))
	}
	j, signed, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{inviteKey}, 1, kind.doc, payload, sigs, decode)
	if err != nil {
		return none, err
	}
	if tenant, id := j.scope(); tenant != inv.Tenant || id != inv.InviteID {
		return none, refuse(bundle.ErrScope, "the join is for tenant %s and invite %s", quote(tenant), quote(id))
	}
	newKey, err := j.PublicKey()
	if err != nil {
		return none, err
	}
	j, _, err = sigdoc.Verify(ctx, v, []ssh.PublicKey{inviteKey, newKey}, 2, kind.doc, signed.Message(), sigs, decode)
	if err != nil {
		return none, err
	}
	return j, nil
}
