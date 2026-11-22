package agentdoc

import (
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// NamespaceAsk is the SSHSIG namespace of an ask. It differs from [NamespaceRequest], so a signed request cannot be
// presented to the CA as an ask, which would ask for a certificate that nobody has approved.
const NamespaceAsk = "tlmaccess-cert-ask"

// MaxAsk is the largest ask, in bytes. Any wire cap of a call that carries an ask is made from this.
const MaxAsk = 1 << 10

// Ask is what an agent tells the CA to get the certificate that its request was approved for. Nothing in it is trusted
// until [VerifyAsk] has checked its signature, tenant and agent, and that its ts is in the window and its ID is unspent
// are the CA's.
type Ask struct {
	Account string `bundle:"account"`
	// Agent is the agent that asks. [VerifyAsk] compares it with the agent whose key it verified under.
	Agent   string `bundle:"agent"`
	Command string `bundle:"command,omitempty"`
	Host    string `bundle:"host"`
	// ID is 16 random bytes that the agent chose, as 32 lower-case hex digits. The CA keeps a spent ID for the window of
	// [CheckWindow] and answers a retry of the same bytes with the certificate it already issued.
	ID string `bundle:"id"`
	// Tenant is the tenant of the agent. Without it, a coordinator that serves 2 tenants could give the document of one
	// to the other.
	Tenant string `bundle:"tenant"`
	TS     uint64 `bundle:"ts"`
	TTL    uint64 `bundle:"ttl_s"`
}

// DecodeAsk decodes raw as an ask and holds it to the rules of the format. It reads bytes that nobody has checked, so
// the CA calls [VerifyAsk], and the agent calls this on the document it has built.
func DecodeAsk(raw []byte) (Ask, error) {
	return canon.DecodeChecked(raw, limits(MaxAsk, 2*policydoc.MaxCommand, 9), Ask.validate)
}

func (a Ask) validate() error {
	switch {
	case !readauth.ValidTenant(a.Tenant):
		return refuse(bundle.ErrName, "tenant %s", quote(a.Tenant))
	case !policydoc.ValidAgentName(a.Agent):
		return refuse(bundle.ErrName, "agent %s", quote(a.Agent))
	case !names.ValidHex16(a.ID):
		return invalid("id %s is not 32 lower-case hex digits", quote(a.ID))
	case !names.ValidLowerHost(a.Host):
		return refuse(bundle.ErrName, "host %s", quote(a.Host))
	case !names.ValidAccount(a.Account):
		return refuse(bundle.ErrName, "account %s", quote(a.Account))
	case a.TTL < policydoc.MinTTL || a.TTL > policydoc.MaxTTL:
		return invalid("ttl_s %d is not %d to %d", a.TTL, policydoc.MinTTL, policydoc.MaxTTL)
	case a.Command != "" && !policydoc.ValidCommand(a.Command):
		return refuse(bundle.ErrName, "command %s", quote(a.Command))
	}
	return nil
}
