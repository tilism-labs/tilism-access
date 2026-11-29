package publish

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// carry is what a publish that drops a key that signs records knows of those records before it asks the owner. unjudged is
// why the plan is empty when the records could not be judged, which never blocks a removal.
type carry struct {
	change   bundle.CarryChange
	plan     bundle.Plan
	records  []bundle.Stored
	entries  map[string]*commonv1.Entry
	servers  []bundle.CarryServer
	unjudged error
	skipped  int
	skipWhy  error
}

// recordKinds follows the rule of bundle.kindOf, which pkg/bundle does not export, so a 5th record namespace is added
// here as well.
var recordKinds = map[string]bundle.Kind{
	bundle.NamespaceRevokeOwner:     bundle.KindRevokeOwner,
	bundle.NamespaceRevokeNarrowing: bundle.KindRevokeNarrowing,
	bundle.NamespaceRevokeAgent:     bundle.KindRevokeAgent,
	bundle.NamespaceRevokeDelegated: bundle.KindRevokeDelegated,
}

var carryNamespace = map[string]string{
	"owner":     bundle.NamespaceRevokeOwner,
	"agent":     bundle.NamespaceRevokeAgent,
	"narrowing": bundle.NamespaceRevokeNarrowing,
}

// carryOf is the carry of the change from head to the policy of c, nil when the change drops no key that signs records. Every
// error ends the publish before the owner is asked, except that a list past what a host holds or too many for
// [bundle.PlanCarry] gives an empty plan and no error, because a cap must not make a removal fail.
func (p Publisher) carryOf(ctx context.Context, paths localstate.Paths, service *svc.Service, tenant string, read coordinator.Signer, head policydoc.Parsed, c compiled) (*carry, error) {
	change := policydoc.CarryFor(head.Doc(), c.doc)
	if len(change.Dropped) == 0 {
		return nil, nil
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the signatures of the records could not be checked: %w", err)
	}
	pass := newCarryPass(v, change)
	list := func(ctx context.Context) iter.Seq2[*commonv1.Entry, error] {
		return listedEntries(ctx, service, tenant, read, p.listCap())
	}
	listErr := pass.run(ctx, list)
	pastHostTotal := errors.Is(listErr, errListPastHostTotal)
	if listErr != nil && !pastHostTotal {
		return nil, fmt.Errorf("nothing was signed, because %w", listErr)
	}
	servers, err := carryServers(ctx, v, head.Doc(), c)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the servers of the carry could not be judged: %w", err)
	}
	out := &carry{change: change, servers: servers, unjudged: listErr, skipped: pass.skipped, skipWhy: pass.skipWhy}
	if pastHostTotal {
		return out, nil
	}
	out.plan, out.unjudged, err = planCarry(bundle.CarryInput{Change: change, Records: pass.records, Servers: servers, Clock: p.Admin.Now()})
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the carry could not be planned: %w", err)
	}
	out.records, out.entries = pass.records, pass.entries
	return out, nil
}

// planCarry is [bundle.PlanCarry] over in, except that a refusal of its bounds ([bundle.ErrLimit]) is returned as unjudged
// beside an empty plan and not as err, because a flood of records must not stop a removal. Any other error is a change or
// documents that the tool built wrongly, and ends the publish.
func planCarry(in bundle.CarryInput) (plan bundle.Plan, unjudged, err error) {
	plan, err = bundle.PlanCarry(in)
	if errors.Is(err, bundle.ErrLimit) {
		return bundle.Plan{}, err, nil
	}
	return plan, nil, err
}

// carryPass is the 1 pass over the coordination service's list that step 1 of the carry makes. It keeps only the records
// that the plan reads, so that a room flooded with the records of other keys never has to fit in memory. An ID is a hash, so
// a target can sort before the retire that names it, and the list is read again for those targets.
type carryPass struct {
	v             sigdoc.Verifier
	tenant        string
	dropped       map[string]map[string]bool
	keys          map[string][]ssh.PublicKey
	ahead, behind map[string]bool
	kept          map[string]bool
	records       []bundle.Stored
	entries       map[string]*commonv1.Entry
	skipped       int
	skipWhy       error
}

func newCarryPass(v sigdoc.Verifier, change bundle.CarryChange) *carryPass {
	pass := &carryPass{
		v: v, tenant: change.Tenant, dropped: map[string]map[string]bool{}, keys: map[string][]ssh.PublicKey{},
		ahead: map[string]bool{}, behind: map[string]bool{}, kept: map[string]bool{}, entries: map[string]*commonv1.Entry{},
	}
	for _, d := range change.Dropped {
		ns := carryNamespace[d.Role]
		if pass.dropped[ns] == nil {
			pass.dropped[ns] = map[string]bool{}
		}
		pass.dropped[ns][string(d.Key.Marshal())] = true
	}
	for _, ns := range bundle.RecordNamespaces() {
		inHead, _ := bundle.NamespaceKeys(change.HeadKeys, ns)
		inNext, _ := bundle.NamespaceKeys(change.NextKeys, ns)
		pass.keys[ns] = slices.Concat(inHead, inNext)
	}
	return pass
}

func (c *carryPass) run(ctx context.Context, list func(context.Context) iter.Seq2[*commonv1.Entry, error]) error {
	for e, err := range list(ctx) {
		if err != nil {
			return err
		}
		if err := c.take(ctx, e); err != nil {
			return err
		}
	}
	if len(c.behind) == 0 {
		return nil
	}
	last := slices.Max(slices.Collect(maps.Keys(c.behind)))
	for e, err := range list(ctx) {
		if err != nil {
			return err
		}
		id := bundle.RecordID(e.GetObject())
		switch {
		case id > last:
			return nil
		case !c.behind[id]:
			continue
		}
		delete(c.behind, id)
		if ns, ok := recordNamespace(e); ok {
			if _, err := c.keep(ctx, e, ns, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *carryPass) take(ctx context.Context, e *commonv1.Entry) error {
	ns, ok := recordNamespace(e)
	if !ok {
		return nil
	}
	id := bundle.RecordID(e.GetObject())
	var retires []string
	if ns == bundle.NamespaceRevokeOwner {
		retires = retiresOf(e)
	}
	if !c.ahead[id] && len(retires) == 0 && !c.namesDropped(e, ns) {
		return nil
	}
	delete(c.ahead, id)
	kept, err := c.keep(ctx, e, ns, id)
	if err != nil || !kept {
		return err
	}
	for _, target := range retires {
		switch {
		case c.kept[target]:
		case target < id:
			c.behind[target] = true
		default:
			c.ahead[target] = true
		}
	}
	return nil
}

// keep adds e to the records of the plan with the keys of head and next that signed it in ns, and reports whether it did. A
// record whose signatures do not verify is kept with no signer, so that no key counts as having signed it and a retire that
// names it still finds it served.
func (c *carryPass) keep(ctx context.Context, e *commonv1.Entry, ns, id string) (bool, error) {
	if err := c.unreadable(ns, e.GetObject()); err != nil {
		c.skipped++
		if c.skipWhy == nil {
			c.skipWhy = fmt.Errorf("record %s: %w", id, err)
		}
		return false, nil
	}
	signers, err := verifiedSigners(ctx, c.v, e, ns, c.keys[ns])
	if err != nil {
		return false, fmt.Errorf("a signature on a record of the list could not be checked: %w", err)
	}
	raw := e.GetObject()
	c.records = append(c.records, bundle.Stored{ID: id, Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }})
	c.entries[id], c.kept[id] = e, true
	return true, nil
}

// unreadable is why the plan could not read raw as a record of namespace ns of the tenant of the change, nil when it can.
// It holds a record to the decoder that [bundle.PlanCarry] reads it with, so that a record that passes is one that the plan
// does not refuse.
func (c *carryPass) unreadable(ns string, raw []byte) error {
	draft, err := bundle.ParseDraft(recordKinds[ns], raw)
	if err != nil {
		return err
	}
	if rev, _ := draft.DraftRevocation(); rev.Tenant != c.tenant {
		return fmt.Errorf("the record is for tenant %q, not for tenant %q", rev.Tenant, c.tenant)
	}
	return nil
}

// namesDropped reports whether a signature of e names a dropped key. It is not verified, so that the record is kept and its
// check decides whether the key signed it.
func (c *carryPass) namesDropped(e *commonv1.Entry, ns string) bool {
	blobs := c.dropped[ns]
	return slices.ContainsFunc(e.GetSigs(), func(sig []byte) bool {
		sigNs, err := sshsig.Namespace(sig)
		if err != nil || sigNs != ns {
			return false
		}
		k, err := sshsig.Signer(sig)
		return err == nil && blobs[string(k.Marshal())]
	})
}

func recordNamespace(e *commonv1.Entry) (string, bool) {
	ns, ok := namespaceOf(e)
	return ns, ok && slices.Contains(bundle.RecordNamespaces(), ns)
}

// retiresOf are the IDs that the owner record e retires, read unverified; the check of its signatures and the plan decide
// what a retire does.
func retiresOf(e *commonv1.Entry) []string {
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, e.GetObject())
	if err != nil {
		return nil
	}
	rev, _ := draft.DraftRevocation()
	var ids []string
	for _, id := range rev.Retire.All() {
		ids = append(ids, id)
	}
	return ids
}

// carryServers are the servers of head and of next, each with the 2 documents that the plan judges it by. A server gets them
// only when the publish sends a document for it and a base that [carryBase] passes, because the helper judges only the
// servers whose bases it is sent.
func carryServers(ctx context.Context, v sigdoc.Verifier, head policydoc.Doc, c compiled) ([]bundle.CarryServer, error) {
	next := make(map[string]*bundle.Grants, len(c.grants))
	for i := range c.grants {
		next[c.grants[i].Server] = &c.grants[i].Grants
	}
	names := slices.Compact(slices.Sorted(slices.Values(slices.Concat(hostNames(head), hostNames(c.doc)))))
	servers := make([]bundle.CarryServer, 0, len(names))
	for _, name := range names {
		_, inHead := head.Hosts.Get(name)
		_, inNext := c.doc.Hosts.Get(name)
		server := bundle.CarryServer{Name: name, InHead: inHead, InNext: inNext, Next: next[name]}
		if run, ok := c.bases[name]; ok && inHead && server.Next != nil {
			var err error
			if server.Head, err = carryBase(ctx, v, head, run); err != nil {
				return nil, err
			}
		}
		servers = append(servers, server)
	}
	return servers, nil
}

// carryBase is the last document of run when each document verifies under the keys that may sign it and the run passes
// [bundle.CheckRun] under head's admin keys and threshold. It is nil, and no error, for a run that fails any of that, which
// leaves the server unjudged. The error is a signature check that did not run to a verdict ([didNotRun]).
func carryBase(ctx context.Context, v sigdoc.Verifier, head policydoc.Doc, run []signer.Entry) (*bundle.Grants, error) {
	admins, threshold := policydoc.NamespaceKeys(head), int(head.AdminThreshold) //nolint:gosec // G115: the threshold is at most 15
	// Each document is verified as the step after the one before it, and the first as the owner document.
	verify := func(entry *commonv1.Entry) (bundle.Current, error) {
		owner, err := verifiedOwnerDocument(ctx, v, admins, threshold, entry)
		if err != nil {
			return bundle.Current{}, err
		}
		return owner.Current(), nil
	}
	parsed := make([]bundle.Parsed, 0, len(run))
	for _, doc := range run {
		next, err := verify(&commonv1.Entry{Object: doc.Doc, Sigs: doc.Sigs})
		switch {
		case err == nil:
			parsed = append(parsed, *next.Doc)
			verify = func(entry *commonv1.Entry) (bundle.Current, error) { return delegatedStep(ctx, v, next, entry) }
		case didNotRun(ctx, err):
			return nil, err
		default:
			return nil, nil
		}
	}
	base, err := bundle.CheckRun(head.Tenant, admins, threshold, parsed)
	if err != nil {
		return nil, nil //nolint:nilerr // a run that fails step 6 judges no server, which is no error of the publish
	}
	return &base, nil
}

func verifiedOwnerDocument(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, threshold int, entry *commonv1.Entry) (bundle.Parsed, error) {
	_, verified, err := sigdoc.Verify(ctx, v, admins, threshold, ownerKind, entry.GetObject(), entry.GetSigs(), unchanged)
	if err != nil {
		return bundle.Parsed{}, err
	}
	return bundle.Parse(verified)
}
