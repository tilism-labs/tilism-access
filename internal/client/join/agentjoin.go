package join

import (
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var ErrAgentKeyIsInviteKey = errors.New("the machine's key is the invite's key, so the join would prove nothing about the machine")

// NewJoin is the join document of the machine whose key is agentKey, dated now and read back with [agentdoc.DecodeJoin] so
// that a join the service would refuse is never signed. It refuses an agent key that is the invite key or its FIDO twin,
// because a join that the token alone could sign proves nothing about the machine.
func (t Token) NewJoin(agentKey ssh.PublicKey, now time.Time) ([]byte, error) {
	if agentKey == nil {
		return nil, errors.New("the join needs the machine's key")
	}
	if err := t.checkJoinInputs(now, ErrAgentKeyIsInviteKey, agentKey); err != nil {
		return nil, err
	}
	doc, err := canon.Encode(agentdoc.Join{
		AgentKey: authorizedLine(agentKey), InviteID: t.inviteID,
		Tenant: t.acct.Tenant, TS: uint64(now.Unix()), //nolint:gosec // G115: checkJoinInputs holds the clock after 1970
	})
	if err != nil {
		return nil, err
	}
	if _, err := agentdoc.DecodeJoin(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// checkJoinInputs runs before anything is encoded and checks that the secret is still held, that no key is the invite key
// or its FIDO twin ([sshsig.SecretID]), and that now is after 1970. Such a key is refused with clash, because a join that
// the token alone could sign proves nothing about the machine. The caller has refused a nil key.
func (t tokenBody) checkJoinInputs(now time.Time, clash error, keys ...ssh.PublicKey) error {
	inviteKey, err := t.inviteSigner()
	if err != nil {
		return err
	}
	invite := sshsig.SecretID(inviteKey.PublicKey())
	for _, k := range keys {
		if sshsig.SecretID(k) == invite {
			return clash
		}
	}
	if now.Unix() <= 0 {
		return errors.New("this machine's clock is before 1970, so a join can't be dated")
	}
	return nil
}

func authorizedLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// SignJoin signs doc in [agentdoc.NamespaceJoin] twice: by the invite key, which shows that the machine holds the token, and
// by agent, which shows that it holds the key that doc names. The invite key's signature comes first.
func (t Token) SignJoin(doc []byte, agent ssh.Signer) ([][]byte, error) {
	inviteKey, err := t.inviteSigner()
	if err != nil {
		return nil, err
	}
	sigs := make([][]byte, 0, 2)
	for _, s := range []ssh.Signer{inviteKey, agent} {
		sig, err := sshsig.Sign(s, agentdoc.NamespaceJoin, doc)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, sig)
	}
	return sigs, nil
}

// ErrInviteKeyProcedure is a token that the invite key was asked to sign for a procedure that it may not call. It repeats
// nothing of the procedure.
var ErrInviteKeyProcedure = errors.New("the invite key signs only the tokens of JoinInvite, GetInvite and, for a device invite, ProveInvite")

// ReadSigner signs the read token of the invite key for GetInvite, the 1 procedure that the key reads with. The key is made
// from the secret on each call, so a cleared secret signs nothing, and a token for any other procedure is
// [ErrInviteKeyProcedure].
func (t tokenBody) ReadSigner(now func() time.Time) coordinator.Signer {
	return t.pinned(agentv1connect.AgentServiceGetInviteProcedure, now,
		func(s ssh.Signer, aud, proc string, _ []byte, at time.Time) (string, error) {
			return readauth.Make(s, aud, proc, at)
		})
}

// CallSigner is [Token.ReadSigner] for JoinInvite, the 1 procedure whose call token covers the request's body.
func (t tokenBody) CallSigner(now func() time.Time) coordinator.Signer {
	return t.pinned(agentv1connect.AgentServiceJoinInviteProcedure, now, readauth.MakeCall)
}

// pinned is a signer that makes a token of the invite key with mk, for the procedure only.
func (t tokenBody) pinned(procedure string, now func() time.Time, mk func(s ssh.Signer, aud, proc string, body []byte, at time.Time) (string, error)) coordinator.Signer {
	return func(aud, proc string, body []byte) (string, error) {
		if proc != procedure {
			return "", ErrInviteKeyProcedure
		}
		s, err := t.inviteSigner()
		if err != nil {
			return "", err
		}
		return mk(s, aud, proc, body, now())
	}
}
