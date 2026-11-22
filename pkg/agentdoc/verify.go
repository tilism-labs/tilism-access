package agentdoc

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Expect is the agent that a reader takes a document from, which the Verify functions hold the document to. A reader
// picks Key from the agent object it expects, never from the document, and the Verify functions compare Tenant and Agent
// so that the key of agent A cannot sign a document that gets agent B's grants.
type Expect struct {
	// Key is the key of the agent's object in the policy that the reader has verified. A nil Key verifies nothing.
	Key ssh.PublicKey
	// Tenant is the coordinator's tenant ID that the reader holds. The reader passes its own, which no document gave
	// it.
	Tenant string
	Agent  string
}

// holds refuses a document for another tenant or agent with [bundle.ErrScope].
func (e Expect) holds(tenant, agent string) error {
	if tenant != e.Tenant || agent != e.Agent {
		return refuse(bundle.ErrScope, "the document is for tenant %s and agent %s", quote(tenant), quote(agent))
	}
	return nil
}

// VerifyRequest checks that sig is a signature by e.Key over payload in [NamespaceRequest], decodes payload, and holds
// its tenant and agent to e with [bundle.ErrScope]. A payload over [MaxRequest] is refused with [bundle.ErrLimit] before
// the verifier is asked, because the verifier hashes the whole message. What needs state, such as the clock
// ([CheckWindow]) and whether the id is new, is not checked.
func VerifyRequest(ctx context.Context, v sigdoc.Verifier, e Expect, payload, sig []byte) (Request, error) {
	r, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{e.Key}, 1, docKind(NamespaceRequest, MaxRequest), payload, [][]byte{sig}, DecodeRequest)
	if err != nil {
		return Request{}, err
	}
	if err := e.holds(r.Tenant, r.Agent); err != nil {
		return Request{}, err
	}
	return r, nil
}

// ErrNoAgent is a request that no agent of the policy signed: its signature is by another key, or it names another tenant or
// agent than the one whose key signed it.
var ErrNoAgent = errors.New("agentdoc: no agent of the policy signed the request")

// VerifyByAnyAgent is [VerifyRequest] under the key of the first agent of d, in the document's order, that accepts the
// request; of 2 agents that share a key, only the one that the request names verifies it. A request that no agent
// verifies is [ErrNoAgent], and a verifier that did not run or that disagrees with Go ends the search with its error
// returned as it is.
func VerifyByAnyAgent(ctx context.Context, v sigdoc.Verifier, d policydoc.Doc, tenant string, payload, sig []byte) (Request, error) {
	for e := range d.Agents.All() {
		key, err := names.KeyLine(e.Value.Key)
		if err != nil {
			continue
		}
		req, err := VerifyRequest(ctx, v, Expect{Key: key, Tenant: tenant, Agent: e.Name}, payload, sig)
		if err == nil || errors.Is(err, sshsig.ErrCannotVerify) || errors.Is(err, sshsig.ErrOpenSSHRefused) {
			return req, err
		}
	}
	return Request{}, ErrNoAgent
}

func VerifyAsk(ctx context.Context, v sigdoc.Verifier, e Expect, payload, sig []byte) (Ask, error) {
	a, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{e.Key}, 1, docKind(NamespaceAsk, MaxAsk), payload, [][]byte{sig}, DecodeAsk)
	if err != nil {
		return Ask{}, err
	}
	if err := e.holds(a.Tenant, a.Agent); err != nil {
		return Ask{}, err
	}
	return a, nil
}
