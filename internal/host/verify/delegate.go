package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer/bundletie"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// RefusalCode is the name of the check that refused a request. It goes to the host's log and nowhere else, since a
// refusal stays on the host.
type RefusalCode string

const (
	CodeChain        RefusalCode = "chain"
	CodeExpired      RefusalCode = "expired"
	CodeWindow       RefusalCode = "window"
	CodeNoAgent      RefusalCode = "no_agent"
	CodeStale        RefusalCode = "stale"
	CodeUntrustedKey RefusalCode = "untrusted_key"
	CodeScope        RefusalCode = "scope"
	CodeRevoked      RefusalCode = "revoked"
	CodeInvalid      RefusalCode = "invalid"
	// CodeRule, CodeNoConfig and CodeJournalFull are the refusals of the host's own rules, its missing configuration and
	// its full journal, which apply gives so that every code of the signer's log has 1 owner.
	CodeRule        RefusalCode = "rule"
	CodeNoConfig    RefusalCode = "no_config"
	CodeJournalFull RefusalCode = "journal_full"
)

// SignRefused is a request that the host will not sign for, and the check that refused it; a caller finds it with
// [errors.As]. Every other error is a fault, which signs nothing either but is never a refusal.
type SignRefused struct {
	Code RefusalCode
	// Why is the host's own text. It names no field of a request that no agent has verified.
	Why string
}

func (r *SignRefused) Error() string { return fmt.Sprintf("verify: refused (%s): %s", r.Code, r.Why) }

func refuse(code RefusalCode, format string, args ...any) *SignRefused {
	return &SignRefused{Code: code, Why: fmt.Sprintf(format, args...)}
}

func refusalOf(err error) *SignRefused {
	switch {
	case errors.Is(err, policydoc.ErrScope):
		return refuse(CodeScope, "%v", err)
	case errors.Is(err, policydoc.ErrExpired):
		return refuse(CodeExpired, "%v", err)
	case errors.Is(err, approval.ErrUntrustedKey):
		return refuse(CodeUntrustedKey, "%v", err)
	}
	return refuse(CodeInvalid, "%v", err)
}

// DelegateFacts is what [Gate] reads. Every field is the host's own; nothing in it comes from a request or from the
// coordinator's word.
type DelegateFacts struct {
	Clock, Mark    time.Time
	Tenant, Server string
	Head           policydoc.Parsed
	HeadOK         bool
	HeadErr        error
	MarkerAllows   bool
	Applied        bundle.Parsed
	AppliedOK      bool
	Held           []string
	Sync           SyncMarks
	Live           LiveRender
	Family         rootgroups.Family
}

// LiveRender is what the live generation says about itself: the grants document it was rendered from, whether a record or
// document still waits to be rendered, whether a readmission is unfinished, whether a staged document is live, and
// whether it has a `taken` file.
type LiveRender struct {
	Document                                    string
	Unrendered, Readmitting, StageLive, TakenOK bool
	Taken                                       []string
}

// Delegate is a host delegate that may judge requests, and only a [Gate] that found the clock not below the time mark
// returns one. The journal of seen IDs compacts at the mark, so a clock set back could otherwise readmit a request.
type Delegate struct {
	id      string
	key     ssh.PublicKey
	tenant  string
	clock   time.Time
	head    policydoc.Doc
	applied bundle.Grants
	reach   map[string]string
	taken   map[string]bool
}

func (d Delegate) ID() string { return d.id }

func (d Delegate) Key() ssh.PublicKey { return d.key }

func (d Delegate) Tenant() string { return d.tenant }

// Gate runs the checks that need no request, in order: 1, 2, 5, 6, 11 and 12. The first that fails is the refusal of
// every request of the run. A *[SignRefused] is a refusal, and any other error is a fault.
func Gate(f DelegateFacts) (Delegate, error) {
	head, err := checkHead(f)
	if err != nil {
		return Delegate{}, err
	}
	g, err := checkApplied(f, head)
	if err != nil {
		return Delegate{}, err
	}
	id, key, err := checkDelegation(f, head, g)
	if err != nil {
		return Delegate{}, err
	}
	if err := checkRender(f); err != nil {
		return Delegate{}, err
	}
	if !Synced(g.RoutineSyncHours, f.Sync, f.Clock, f.Mark) {
		return Delegate{}, refuse(CodeChain, "the host does not count as synced")
	}
	taken := make(map[string]bool, len(f.Live.Taken))
	for _, agent := range f.Live.Taken {
		taken[agent] = true
	}
	return Delegate{id: id, key: key, tenant: f.Tenant, clock: f.Clock, head: head, applied: g, reach: rootReaching(g, f.Family), taken: taken}, nil
}

// checkHead checks that the host holds a head that has not expired and a marker that allows signing, and that its clock is
// not below its time mark. The marker comes before the expiry, so an expired head with no marker is [CodeChain].
func checkHead(f DelegateFacts) (policydoc.Doc, error) {
	switch {
	case f.HeadErr != nil && !errors.Is(f.HeadErr, policydoc.ErrExpired):
		return policydoc.Doc{}, fmt.Errorf("verify: the follower could not give its head: %w", f.HeadErr)
	case !f.MarkerAllows:
		return policydoc.Doc{}, refuse(CodeChain, "the marker allows no signing")
	case errors.Is(f.HeadErr, policydoc.ErrExpired):
		return policydoc.Doc{}, refuse(CodeExpired, "the head has expired")
	case !f.HeadOK:
		return policydoc.Doc{}, refuse(CodeChain, "the host holds no head")
	case f.Clock.Before(f.Mark):
		return policydoc.Doc{}, refuse(CodeExpired, "the clock is below the time mark")
	}
	return f.Head.Doc(), nil
}

func checkApplied(f DelegateFacts, head policydoc.Doc) (bundle.Grants, error) {
	if !f.AppliedOK {
		return bundle.Grants{}, refuse(CodeChain, "no grants document has applied")
	}
	g, ok := f.Applied.Grants()
	if !ok {
		return bundle.Grants{}, refuse(CodeChain, "the applied document is no grants document")
	}
	if err := bundletie.Check(head, g); err != nil {
		return bundle.Grants{}, refuse(CodeChain, "the applied document is not tied to the head: %v", err)
	}
	if g.Server != f.Server {
		return bundle.Grants{}, refuse(CodeChain, "the applied document is for another server")
	}
	return g, nil
}

// checkDelegation checks that the head's delegation for this host is in force, its 1 key is one that this host's TPM
// holds, and the applied document's delegation of the same ID has that 1 key and no other.
func checkDelegation(f DelegateFacts, head policydoc.Doc, g bundle.Grants) (string, ssh.PublicKey, error) {
	id, ok := head.HostDelegation(f.Server)
	if !ok {
		return "", nil, refuse(CodeUntrustedKey, "the head has no delegation for this host")
	}
	if err := policydoc.CheckDelegation(head, id, f.Clock); err != nil {
		return "", nil, refusalOf(err)
	}
	want, _ := head.Delegations.Get(id)
	key, ok := soleKey(want.Keys)
	if !ok || !slices.ContainsFunc(f.Held, func(line string) bool { return sameLine(line, key) }) {
		return "", nil, refuse(CodeUntrustedKey, "the delegation's key is not 1 that this host's TPM holds")
	}
	have, _ := g.Delegations.Get(id)
	if appliedKey, ok := soleKey(have.Keys); !ok || !sameKey(appliedKey, key) {
		return "", nil, refuse(CodeUntrustedKey, "the applied document's delegation does not have this 1 key")
	}
	return id, key, nil
}

// checkRender checks that the live generation was rendered from the applied document and every record, with no record
// waiting to be rendered or judged again and no staged document live, and that it has the `taken` file. A readmission
// counts as unfinished from the moment its document applies, so a host whose walk is deferred signs nothing until the
// walk ends.
func checkRender(f DelegateFacts) error {
	switch {
	case f.Live.Unrendered:
		return refuse(CodeRevoked, "a record or document waits to be rendered")
	case f.Live.Readmitting:
		return refuse(CodeRevoked, "a refused record waits to be judged again under the applied document")
	case f.Live.Document != f.Applied.Hash():
		return refuse(CodeRevoked, "the live generation is not rendered from the applied document")
	case f.Live.StageLive:
		return refuse(CodeRevoked, "a staged document is live")
	case !f.Live.TakenOK:
		return refuse(CodeRevoked, "the live generation lists no taken agents")
	}
	return nil
}

// rootReaching is the accounts of g that reach root on a host of family, by the walk that apply renders lines with, and
// not by the union of every family that the head's walk reads.
func rootReaching(g bundle.Grants, family rootgroups.Family) map[string]string {
	var pairs []rootgroups.Pair
	for r := range g.Roles.All() {
		for _, group := range r.Value.Groups.All() {
			pairs = append(pairs, rootgroups.Pair{Account: r.Value.Account, Group: group})
		}
	}
	return g.RootReaching(rootgroups.Seeds(family, pairs)...)
}

// Request is check 3: the request verifies under the key that the head gives the agent that signed it, and its ts is in the
// window of a stored request. A request that no agent signed is [CodeNoAgent], and a verifier that did not run is a fault.
func (d Delegate) Request(ctx context.Context, v sigdoc.Verifier, payload, sig []byte) (agentdoc.Request, error) {
	req, err := agentdoc.VerifyByAnyAgent(ctx, v, d.head, d.tenant, payload, sig)
	switch {
	case errors.Is(err, agentdoc.ErrNoAgent):
		// No agent verified the payload, so it is named by its hash and nothing it says.
		return agentdoc.Request{}, refuse(CodeNoAgent, "no agent of the head signed the request with the hash sha256:%x", sha256.Sum256(payload))
	case err != nil:
		return agentdoc.Request{}, fmt.Errorf("verify: the request could not be verified: %w", err)
	}
	if err := agentdoc.CheckStoredWindow(req.TS, d.clock); err != nil {
		return agentdoc.Request{}, refuse(CodeWindow, "%v", err)
	}
	return req, nil
}

// Judge judges a request that [Delegate.Request] returned, at the clock of the gate, and returns the unsigned certificate
// that [approval.Build] made. stale says whether the host has acted on an ID.
func (d Delegate) Judge(req agentdoc.Request, stale func(id string) bool) (*ssh.Certificate, error) {
	if stale(req.ID) {
		return nil, refuse(CodeStale, "the host has acted on request %s", req.ID)
	}
	if !d.agentKeyApplied(req.Agent) {
		return nil, refuse(CodeChain, "the head's key for agent %s is not 1 of its keys in the applied document", req.Agent)
	}
	cert, err := approval.Build(d.head, d.tenant, d.key, req, d.clock)
	if err != nil {
		return nil, refusalOf(err)
	}
	if _, reaches := d.reach[req.Account]; reaches && req.Command == "" {
		return nil, refuse(CodeScope, "account %s reaches root on this host, and the request has no command", req.Account)
	}
	return cert, nil
}

// agentKeyApplied reports whether the applied document has the agent and the head's key for it is 1 of the agent's keys there.
func (d Delegate) agentKeyApplied(agent string) bool {
	entry, ok := d.head.Agents.Get(agent)
	if !ok {
		return false
	}
	want, err := names.KeyLine(entry.Key)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(d.appliedAgentKeys(agent), func(k ssh.PublicKey) bool { return sameKey(k, want) })
}

// appliedAgentKeys are the keys of the agent in the applied document. A line that is no key matches nothing, since the
// parse of the document refused it.
func (d Delegate) appliedAgentKeys(agent string) []ssh.PublicKey {
	entry, _ := d.applied.Agents.Get(agent)
	var keys []ssh.PublicKey
	for _, line := range entry.Keys.All() {
		if k, err := names.KeyLine(line); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

// LiveQuery asks the live generation what sshd reads now: KRL whether its key revocation list revokes each
// authorized_keys line, and KeysFile 1 account's authorized keys. A query that fails returns an error and never an
// answer.
type LiveQuery interface {
	KRL(keys [][]byte) ([]bool, error)
	KeysFile(account string) ([]byte, error)
}

// Revoked refuses cert with [CodeRevoked] when the host's records take the agent, when the key revocation list revokes
// the certificate, the delegation's key or a key of the agent, or when the account's keys file holds no bounded line of
// the delegation's key for the certificate's principal and command. cert must have passed [approval.CheckDelegateCert].
func (d Delegate) Revoked(cert *ssh.Certificate, req agentdoc.Request, q LiveQuery) error {
	if d.taken[req.Agent] {
		return refuse(CodeRevoked, "the host's records take agent %s", req.Agent)
	}
	keys := [][]byte{ssh.MarshalAuthorizedKey(cert), ssh.MarshalAuthorizedKey(d.key)}
	for _, k := range d.appliedAgentKeys(req.Agent) {
		keys = append(keys, ssh.MarshalAuthorizedKey(k))
	}
	revoked, err := q.KRL(keys)
	switch {
	case err != nil:
		return fmt.Errorf("verify: the key revocation list could not be queried: %w", err)
	case len(revoked) != len(keys):
		return fmt.Errorf("verify: the key revocation list answered for %d of %d keys", len(revoked), len(keys))
	case slices.Contains(revoked, true):
		return refuse(CodeRevoked, "the live key revocation list revokes the certificate, the delegation's key or the agent's")
	}
	file, err := q.KeysFile(req.Account)
	if err != nil {
		return fmt.Errorf("verify: the keys file of account %s could not be read: %w", req.Account, err)
	}
	if !render.HasBoundedLine(file, d.key, cert.ValidPrincipals[0], cert.CriticalOptions["force-command"]) {
		return refuse(CodeRevoked, "the live generation has no line of the delegation for the certificate")
	}
	return nil
}

func soleKey(lines canon.List[string]) (ssh.PublicKey, bool) {
	if lines.Len() != 1 {
		return nil, false
	}
	k, err := names.KeyLine(lines.At(0))
	if err != nil {
		return nil, false
	}
	return k, true
}

// sameLine reports whether the key line is the key, by wire form, which a comment or a FIDO twin does not change.
func sameLine(line string, key ssh.PublicKey) bool {
	k, err := names.KeyLine(line)
	if err != nil {
		return false
	}
	return sameKey(k, key)
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }
