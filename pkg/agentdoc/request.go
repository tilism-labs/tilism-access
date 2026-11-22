package agentdoc

import (
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const NamespaceRequest = "tlmaccess-agent-request"

// MaxRequest is the largest request, in bytes, and any wire cap of a call that carries a request is made from this.
const MaxRequest = 2 << 10

const maxReason = 500

// Request is what an agent asks the owner to approve, a document that the owner's device or a delegate reads later from
// storage, which is why the agent's key signs it. Nothing in it is trusted until [VerifyRequest] has checked its
// signature, tenant and agent.
type Request struct {
	Account string `bundle:"account"`
	Agent   string `bundle:"agent"`
	// CIToken is the job token of the CI system that the agent runs in, absent when it has none. It is a secret, so no
	// error or log line of this package or of its callers holds it.
	CIToken string `bundle:"ci_token,omitempty"`
	Command string `bundle:"command,omitempty"`
	Host    string `bundle:"host"`
	ID      string `bundle:"id"`
	Reason  string `bundle:"reason"`
	Tenant  string `bundle:"tenant"`
	TS      uint64 `bundle:"ts"`
	TTL     uint64 `bundle:"ttl_s"`
}

// DecodeRequest decodes raw as a request and holds it to the rules of the format. It reads unchecked bytes, so a reader
// calls [VerifyRequest].
func DecodeRequest(raw []byte) (Request, error) {
	return canon.DecodeChecked(raw, limits(MaxRequest, 2*maxReason, 11), Request.validate)
}

func (r Request) validate() error {
	shared := Ask{Account: r.Account, Agent: r.Agent, Command: r.Command, Host: r.Host, ID: r.ID, Tenant: r.Tenant, TS: r.TS, TTL: r.TTL}
	if err := shared.validate(); err != nil {
		return err
	}
	if !names.Text(r.Reason, 1, maxReason) {
		return invalid("reason is not 1 to %d printable characters", maxReason)
	}
	// The token is a secret, so the refusal names the rule and never quotes it.
	if r.CIToken != "" && !names.ValidCIToken(r.CIToken) {
		return invalid("ci_token is not 1 to %d letters, digits, '-', '_' and '.'", names.MaxCIToken)
	}
	return nil
}
