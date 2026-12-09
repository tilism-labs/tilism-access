package publish

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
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
	offered  []carriedItem
	why      string
	keep     keepFunc
	lead     keepFunc
	// held are served owner records that keep what they carry already, which keep leaves out so that no second copy is signed.
	held          []bundle.Revocation
	withoutGrants bool
	pairs         [][]byte
	now           time.Time
	rest          int
	agents        []string
	maxLines      int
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

func recordNamespaceOf(role string) string {
	if ns, ok := carryNamespace[role]; ok {
		return ns
	}
	return bundle.NamespaceRevokeDelegated
}

// carryOf is the carry of the change from head to c's policy, and nil when the change drops no key that signs records. Every error ends the publish before the owner is
// asked, except that a list past what a host holds gives an empty plan and no error, because a cap must not make a removal fail. Servers are judged by the bases sent to
// the signer, so this device and the helper judge the same servers.
func (p Publisher) carryOf(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Parsed, c compiled) (*carry, error) {
	cr, err := p.plannedCarry(ctx, paths, service, s, read, head, c)
	if err != nil || cr == nil {
		return cr, err
	}
	if err := p.offer(cr, c); err != nil {
		return nil, err
	}
	return cr, nil
}

// plannedCarry is [Publisher.carryOf] before the offer, with no keep, which its caller sets, so a caller that drops the
// whole carry packs none of it. The pass feeds the kept set before the carry is planned ([Publisher.keepSeen]).
func (p Publisher) plannedCarry(ctx context.Context, paths localstate.Paths, service *svc.Service, s *keys.State, read coordinator.Signer, head policydoc.Parsed, c compiled) (*carry, error) {
	change := policydoc.CarryFor(head.Doc(), c.doc)
	if len(change.Dropped) == 0 {
		return nil, nil
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the signatures of the records could not be checked: %w", err)
	}
	pass := newCarryPass(v, change)
	seen := newTenantPass(paths.Owner)
	list := func(ctx context.Context) iter.Seq2[*commonv1.Entry, error] {
		return seen.entries(ctx, service, s.Tenant, read, p.listCap())
	}
	listErr := pass.run(ctx, list)
	p.keepSeen(ctx, paths.Owner, s.Tenant, v, head.Doc(), seen)
	pastHostTotal := errors.Is(listErr, errListPastHostTotal)
	if listErr != nil && !pastHostTotal {
		return nil, fmt.Errorf("nothing was signed, because %w", listErr)
	}
	servers, err := carryServers(ctx, v, head.Doc(), c)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the servers of the carry could not be judged: %w", err)
	}
	rest, err := p.sentRest(paths, s, c)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because %w", err)
	}
	out := &carry{change: change, servers: servers, unjudged: listErr, skipped: pass.skipped, skipWhy: pass.skipWhy, now: p.Admin.Now(), rest: rest, maxLines: p.maxLinesOverride}
	if !pastHostTotal {
		out.plan, out.unjudged, err = planCarry(bundle.CarryInput{Change: change, Records: pass.records, Servers: servers, Clock: out.now})
		if err != nil {
			return nil, fmt.Errorf("nothing was signed, because the carry could not be planned: %w", err)
		}
		out.records, out.entries = pass.records, pass.entries
	}
	return out, nil
}

// offer sets what the owner may keep of cr and the default keep, every offered item but the narrowing key's. Records that fit only without the grants documents leave the documents out, and records that fit in neither
// are offered for nothing, because a cap never blocks a removal.
func (p Publisher) offer(cr *carry, c compiled) error {
	cr.keep = keepEvery(nil)
	cr.lead = cr.keep
	items := cr.carriedItems()
	if len(items) == 0 {
		return nil
	}
	cr.keep = keepEvery(items)
	records, err := p.packCarry(cr, bundle.PackCarry)
	if err != nil {
		return err
	}
	fits, withoutGrants := p.carryFits(c, records)
	if !fits {
		cr.keep = keepEvery(nil)
		cr.lead = cr.keep
		cr.why = fmt.Sprintf("This change signs none of the %s that it carries again, because the records that would are too large to keep with it, so they lapse as the lines above say.", revocationCount(len(items)))
		return nil
	}
	cr.offered, cr.pairs, cr.withoutGrants = items, records, withoutGrants
	cr.keep = cr.keepByDefault(items)
	cr.lead = cr.keep
	if cr.dropsNarrowing() {
		cr.pairs, err = p.packCarry(cr, bundle.PackCarry)
	}
	return err
}

func (c *carry) narrowingIDs() map[string]bool {
	ids := map[string]bool{}
	for _, r := range c.records {
		if r.Namespace == bundle.NamespaceRevokeNarrowing {
			ids[r.ID] = true
		}
	}
	return ids
}

func (c *carry) dropsNarrowing() bool {
	narrowing := c.narrowingIDs()
	return slices.ContainsFunc(c.offered, func(it carriedItem) bool { return narrowing[it.id] })
}

// keepByDefault is the keep of items that the owner's answer starts from: every item but those of the narrowing key's records,
// because the coordinator signed those and the owner never read them, so the owner's signature goes on them only by the owner's
// choice.
func (c *carry) keepByDefault(items []carriedItem) keepFunc {
	narrowing := c.narrowingIDs()
	return keepEvery(slices.DeleteFunc(slices.Clone(items), func(it carriedItem) bool { return narrowing[it.id] }))
}

// carryFits reports whether records fit the file that keeps the change, and withoutGrants whether they fit it only when
// the file leaves out grants documents.
func (p Publisher) carryFits(c compiled, records [][]byte) (fits, withoutGrants bool) {
	if p.fitsWith(c, records) {
		return true, false
	}
	policyOnly := c
	policyOnly.overCap = true
	if !c.overCap && p.fitsWith(policyOnly, records) {
		return true, true
	}
	return false, false
}

func (p Publisher) fitsWith(c compiled, records [][]byte) bool {
	sizes := c.keptSizes()
	for _, r := range records {
		sizes = append(sizes, len(r))
	}
	return p.fits(sizes...) == nil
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
	admins        map[string]map[string]bool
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
		ns := recordNamespaceOf(d.Role)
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
	if !c.ahead[id] && len(retires) == 0 && !namesKeyOf(e, ns, c.dropped[ns]) && !namesKeyOf(e, ns, c.admins[ns]) {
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

// keep adds e to the records of the plan with the keys of head and next that signed it in ns, and reports whether it did.
// A record signed by no key of head or next is kept with no signer, so that no key counts as having signed it, and one
// with no signature that verifies is left out as one the service does not serve.
func (c *carryPass) keep(ctx context.Context, e *commonv1.Entry, ns, id string) (bool, error) {
	raw := e.GetObject()
	if err := c.unreadable(ns, raw); err != nil {
		c.skipped++
		if c.skipWhy == nil {
			c.skipWhy = fmt.Errorf("record %s: %w", id, err)
		}
		return false, nil
	}
	sigs := entrySigs(ns, raw, e.GetSigs(), c.keys[ns])
	if len(sigs) == 0 {
		return false, nil
	}
	e = &commonv1.Entry{Object: raw, Sigs: sigs}
	signers, err := verifiedSigners(ctx, c.v, e, ns, c.keys[ns])
	if err != nil {
		return false, fmt.Errorf("a signature on a record of the list could not be checked: %w", err)
	}
	c.records = append(c.records, bundle.Stored{ID: id, Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }})
	c.entries[id], c.kept[id] = e, true
	return true, nil
}

// entrySigs are the signatures of sigs that are by a key of trusted and verify over raw in ns. A failing signature is left out
// so that a coordinator that adds one can't make the helper refuse the request, and the keys are filtered first because
// [sshsig.Prune] keeps 1 signature for a key and its FIDO twin.
func entrySigs(ns string, raw []byte, sigs [][]byte, trusted []ssh.PublicKey) [][]byte {
	byRole := slices.DeleteFunc(slices.Clone(sigs), func(sig []byte) bool { return !signedByOneOf(sig, trusted) })
	if byRole = sshsig.Prune(ns, raw, byRole); len(byRole) > 0 {
		return byRole
	}
	verified := sshsig.Prune(ns, raw, sigs)
	if len(verified) == 0 {
		return nil
	}
	shortest := verified[0]
	for _, sig := range verified[1:] {
		if len(sig) < len(shortest) {
			shortest = sig
		}
	}
	return [][]byte{shortest}
}

// signedByOneOf reports whether the signature sig names a key of keys, by exact encoding. It verifies nothing.
func signedByOneOf(sig []byte, keys []ssh.PublicKey) bool {
	k, err := sshsig.Signer(sig)
	if err != nil {
		return false
	}
	blob := k.Marshal()
	return slices.ContainsFunc(keys, func(key ssh.PublicKey) bool { return bytes.Equal(key.Marshal(), blob) })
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

// namesKeyOf reports whether a signature of e names, in ns, a key whose encoding blobs holds. The signature is not verified, so
// that the record is kept and its check decides whether the key signed it.
func namesKeyOf(e *commonv1.Entry, ns string, blobs map[string]bool) bool {
	if len(blobs) == 0 {
		return false
	}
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
		server := bundle.CarryServer{Name: name, InHead: inHead, InNext: inNext, Next: next[name], Bundled: next[name] != nil}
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

type carriedItem struct {
	id     string
	retire bool
	index  int
}

// carriedItems are the entries and retires that the plan carries, in plan order. The owner can keep only these.
func (c *carry) carriedItems() []carriedItem {
	var items []carriedItem
	for _, d := range c.plan.Records {
		for i, e := range d.Entries {
			if e.Carried {
				items = append(items, carriedItem{d.ID, false, i})
			}
		}
		for i, r := range d.Retires {
			if r.Carried {
				items = append(items, carriedItem{d.ID, true, i})
			}
		}
	}
	return items
}

func (c *carry) words(naming carryNames, it carriedItem) (string, error) {
	d := c.plan.Find(it.id)
	if d == nil {
		return "", fmt.Errorf("the record %s is not one of the plan's", it.id)
	}
	if it.retire {
		return "the retire of the record " + d.Retires[it.index].Target, nil
	}
	t := d.Entries[it.index].Target
	who, what, err := naming.words(it.id, it.index, t)
	return fmt.Sprintf("the revocation of %s (%s)%s", who, what, entryFields(t)), err
}

// carryChoice asks the owner, after the description, to keep every offered item, drop them all, or choose 1 by 1, and sets c.keep. With no terminal nobody is asked and
// the default keep stands, because such a run is an app's, whose helper shows the owner every item. Any other answer is an error, because a guess would sign or drop what
// the owner did not choose.
func (p Publisher) carryChoice(c *carry, head policydoc.Doc) error {
	if c.why != "" {
		say(p.Admin.Err, "%s\n", c.why)
	}
	items := c.offered
	if len(items) == 0 || !p.Admin.Terminal {
		return nil
	}
	// A byte at a time, so that the answers leave the owner's next question where it is.
	in := bufio.NewReader(byteReader{p.Admin.In})
	question, options := fmt.Sprintf("Keep the %s that this change signs again? Answer y to keep them all, n to drop them all, or c to choose.", revocationCount(len(items))), "Y/n/c"
	if c.dropsNarrowing() {
		question, options = fmt.Sprintf("Keep the %s that this change signs again, but the narrowing key's? Answer y to keep them so, k to keep the narrowing key's too, n to drop them all, or c to choose.", revocationCount(len(items))), "Y/k/n/c"
	}
	switch answer, err := p.readAnswer(in, question, options); {
	case err != nil:
		return err
	case answer == "" || answer == "y" || answer == "yes":
		return nil
	case answer == "k" && c.dropsNarrowing():
		c.keep = keepEvery(items)
		return nil
	case answer == "n" || answer == "no":
		c.keep = keepEvery(nil)
		return nil
	case answer != "c" && answer != "choose":
		return notAnAnswer(answer, "y, n or c")
	}
	naming, err := c.names(head)
	if err != nil {
		return err
	}
	var kept []carriedItem
	for _, it := range items {
		words, err := c.words(naming, it)
		if err != nil {
			return fmt.Errorf("nothing was signed, because an item of the carry can't be described: %w", err)
		}
		switch answer, err := p.readAnswer(in, "Keep "+words+"?", "Y/n"); {
		case err != nil:
			return err
		case answer == "n" || answer == "no":
		case answer != "" && answer != "y" && answer != "yes":
			return notAnAnswer(answer, "y or n")
		default:
			kept = append(kept, it)
		}
	}
	c.keep = keepEvery(kept)
	return nil
}

// showAnswer writes the lead of c to w again when the owner's answer keeps another set of items than the lead was worded from, so
// that the headlines the owner reads last before "Sign and publish this?" are those of what is signed. The records are packed
// again for the answer first, because the floor's headline counts them.
func (p Publisher) showAnswer(w io.Writer, head policydoc.Doc, c *carry) error {
	lead := c.lead
	if lead == nil {
		lead = keepEvery(c.offered)
	}
	if !slices.ContainsFunc(c.offered, func(it carriedItem) bool {
		return c.keep(it.id, it.retire, it.index) != lead(it.id, it.retire, it.index)
	}) {
		return nil
	}
	var err error
	if c.pairs, err = p.packCarry(c, bundle.PackCarry); err != nil {
		return err
	}
	answered, err := c.text(head)
	if err != nil {
		return err
	}
	for _, line := range answered.lead {
		say(w, "%s\n", line)
	}
	if answered.kept != "" {
		say(w, "%s\n", answered.kept)
	}
	return nil
}

func revocationCount(n int) string {
	if n == 1 {
		return "1 revocation"
	}
	return fmt.Sprintf("%d revocations", n)
}

func keepEvery(items []carriedItem) keepFunc {
	kept := make(map[carriedItem]bool, len(items))
	for _, it := range items {
		kept[it] = true
	}
	return func(id string, retire bool, index int) bool { return kept[carriedItem{id, retire, index}] }
}

// readAnswer returns the 1 line that the owner answers, in lower case and trimmed. The end of input is an empty answer,
// which the questions read as their default.
func (p Publisher) readAnswer(in *bufio.Reader, question, options string) (string, error) {
	say(p.Admin.Err, "%s [%s] ", question, options)
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(line)), nil
}

func notAnAnswer(answer, options string) error {
	return fmt.Errorf("%s is not an answer: say %s or nothing, so nothing was signed", canon.Quote([]byte(answer)), options)
}

type keptScopes struct {
	tenant  bool
	servers map[string]bool
}

func (k *keptScopes) add(scope string) {
	if k.servers == nil {
		k.servers = map[string]bool{}
	}
	if server, ok := strings.CutPrefix(scope, names.ScopeServerPrefix); ok {
		k.servers[server] = true
		return
	}
	k.tenant = true
}

func scopesOf[K comparable](m map[K]*keptScopes, k K) *keptScopes {
	if m[k] == nil {
		m[k] = &keptScopes{}
	}
	return m[k]
}

// targetKeep is c.keep decided per target: an item is kept when the packed records sign its target again on every server of its
// verdict's CarryOn, whichever listed copy is signed. The headlines read this and not c.keep, because c.keep answers for a copy
// and a headline for a target.
func (c *carry) targetKeep() (itemKeep, error) {
	revocations, err := bundle.PackCarry(c.change.Tenant, c.plan, c.keep, 1, func(string) bool { return false })
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the carry could not be packed: %w", err)
	}
	return keptBy(c.plan, slices.Concat(revocations, c.held)), nil
}

// keptBy is what the owner records revocations keep of plan, as [carry.targetKeep] decides it. It tells a record of tenant
// scope apart from server pairs, because only the first keeps an item on every server enrolled later.
func keptBy(plan bundle.Plan, revocations []bundle.Revocation) itemKeep {
	entries, retires := map[bundle.Target]*keptScopes{}, map[string]*keptScopes{}
	for _, r := range revocations {
		for _, t := range r.Add.All() {
			scopesOf(entries, t).add(r.Scope)
		}
		for _, id := range r.Retire.All() {
			scopesOf(retires, id).add(r.Scope)
		}
	}
	return func(id string, retire bool, index int) keptItem {
		d := plan.Find(id)
		if d == nil {
			return keptItem{}
		}
		var verdict bundle.Verdict
		var scopes *keptScopes
		if retire {
			verdict, scopes = d.Retires[index].Verdict, retires[d.Retires[index].Target]
		} else {
			verdict, scopes = d.Entries[index].Verdict, entries[d.Entries[index].Target]
		}
		if scopes == nil || !verdict.Carried {
			return keptItem{}
		}
		if k := (keptItem{kept: true, tenant: scopes.tenant}); k.atTenant(*d, verdict) {
			return k
		}
		return keptItem{kept: !slices.ContainsFunc(verdict.CarryOn, func(server string) bool { return !scopes.servers[server] })}
	}
}

type carryPacker func(tenant string, plan bundle.Plan, keep keepFunc, ts uint64, taken func(id string) bool) ([]bundle.Revocation, error)

// packCarry is the canonical bytes of the owner records that sign again what c.keep keeps of the plan, none when the owner kept
// nothing. Each is held to [bundle.CheckCarry], the check that a helper makes, before anything is signed, and a refusal is a bug
// of the tool that ends the publish.
func (p Publisher) packCarry(c *carry, pack carryPacker) ([][]byte, error) {
	taken := func(id string) bool { return c.entries[id] != nil }
	revocations, err := pack(c.change.Tenant, c.plan, c.keep, uint64(p.Admin.Now().Unix()), taken) //nolint:gosec // G115: the clock is after 1970
	if err != nil {
		return nil, fmt.Errorf("nothing was signed, because the carry could not be packed: %w", err)
	}
	if len(revocations) == 0 {
		return nil, nil
	}
	if err := bundle.CheckCarry(bundle.CarryInput{Change: c.change, Records: c.requested(), Servers: c.servers}, revocations); err != nil {
		return nil, fmt.Errorf("nothing was signed, because the records of the carry fail the helper's check: %w", err)
	}
	records := make([][]byte, len(revocations))
	for i, r := range revocations {
		if _, records[i], err = bundle.NewRevocationDraft(bundle.KindRevokeOwner, r); err != nil {
			return nil, fmt.Errorf("nothing was signed, because record %d of the carry could not be encoded: %w", i, err)
		}
	}
	return records, nil
}

func (c *carry) requestedIDs() []string {
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] && c.entries[id] != nil {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, d := range c.plan.Records {
		add(d.ID)
	}
	for _, d := range c.plan.Records {
		for _, r := range d.Retires {
			add(r.Target)
		}
	}
	return ids
}

func (c *carry) requested() []bundle.Stored {
	byID := make(map[string]bundle.Stored, len(c.records))
	for _, r := range c.records {
		byID[r.ID] = r
	}
	ids := c.requestedIDs()
	records := make([]bundle.Stored, len(ids))
	for i, id := range ids {
		records[i] = byID[id]
	}
	return records
}

func (c *carry) requestEntries() []signer.Entry {
	if c == nil {
		return nil
	}
	ids := c.requestedIDs()
	entries := make([]signer.Entry, len(ids))
	for i, id := range ids {
		entries[i] = signer.Entry{Doc: c.entries[id].GetObject(), Sigs: c.entries[id].GetSigs()}
	}
	return entries
}

// keptRecords pairs each record with the 1 signature that the gate made of it. The gate signs each record once, so
// signatures holds 1 for each record, in order.
func keptRecords(records, signatures [][]byte) []changes.Record {
	kept := make([]changes.Record, len(records))
	for i, raw := range records {
		kept[i] = changes.Record{Entry: &commonv1.Entry{Object: raw, Sigs: [][]byte{signatures[i]}}}
	}
	return kept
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

// verifiedSigners are the keys of trusted whose signatures of e in namespace verify under v. A refusal of the signatures gives
// none, and an error is only a check that did not run to a verdict ([didNotRun]), which stops the caller.
func verifiedSigners(ctx context.Context, v sigdoc.Verifier, e *commonv1.Entry, namespace string, trusted []ssh.PublicKey) ([]ssh.PublicKey, error) {
	if len(trusted) == 0 {
		return nil, nil
	}
	verified, err := v.VerifyAll(ctx, trusted, namespace, e.GetObject(), e.GetSigs(), 1)
	switch {
	case err == nil:
		return verified.Keys(), nil
	case didNotRun(ctx, err):
		return nil, err
	}
	return nil, nil
}

// didNotRun reports whether err says that a signature check did not run to a verdict: [sshsig.ErrCannotVerify], the 2 errors of
// a missing or unusable ssh-keygen, or a context that ended. Any other refusal is a verdict, so a check that did not run is
// never taken for a clean record.
func didNotRun(ctx context.Context, err error) bool {
	return errors.Is(err, sshsig.ErrCannotVerify) || errors.Is(err, sshsig.ErrOpenSSHMissing) || errors.Is(err, sshsig.ErrOpenSSHUnsupported) || ctx.Err() != nil
}
