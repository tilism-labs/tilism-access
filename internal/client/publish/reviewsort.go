package publish

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

type review struct {
	r       revocation
	doc     policydoc.Doc
	now     time.Time
	owed    owedRetires
	drops   []bundle.DroppedKey
	servers []string
	open    [][]string
	pass    *carryPass
	served  map[string]*bundle.Grants
	retired map[string]map[string]bool
	held    map[string]bool
	records []*reviewed
	skipped int
	skipWhy error
	waiting int
}

type reviewed struct {
	retiredRecord
	raw     []byte
	retire  string
	earlier bool
}

// examine is the review for owed, which writes, signs and posts nothing. The pass feeds the kept set before the sort
// ([Publisher.keepSeen]).
func (r revocation) examine(ctx context.Context, paths localstate.Paths, owed owedRetires, in reviewInput) (*review, error) {
	rv := &review{r: r, doc: r.head.Doc(), now: r.p.Admin.Now(), owed: owed, retired: map[string]map[string]bool{}}
	for _, o := range owed.Owed {
		k, _ := o.dropped()
		rv.drops = append(rv.drops, k)
	}
	for e := range rv.doc.Hosts.All() {
		rv.servers = append(rv.servers, e.Name)
	}
	if err := rv.openServers(ctx, paths); err != nil {
		return nil, err
	}
	rv.pass = newReviewPass(r.verifier, rv.doc, rv.drops)
	seen := newTenantPass(r.owner)
	list := func(ctx context.Context) iter.Seq2[*commonv1.Entry, error] {
		return seen.entries(ctx, r.service, r.s.Tenant, r.read.Read, r.p.listCap())
	}
	passErr := rv.pass.run(ctx, list)
	r.keepSeen(ctx, seen)
	if passErr != nil {
		return nil, fmt.Errorf("%w, so nothing was retired", passErr)
	}
	rv.skipped, rv.skipWhy = rv.pass.skipped, rv.pass.skipWhy
	var err error
	if rv.served, err = rv.servedDocs(ctx, paths); err != nil {
		return nil, err
	}
	if rv.held, err = heldRetires(paths.Owner, r.s.Tenant); err != nil {
		return nil, fmt.Errorf("%w, so nothing was retired", err)
	}
	var takeErr error
	listErr := policydoc.ListDroppedRecords(rv.doc, rv.drops, storedSeq(rv.pass.records), rv.now, func(rec bundle.ListedRecord) bool {
		takeErr = rv.take(rec)
		return takeErr == nil
	}, func(sk bundle.SkippedRecord) { rv.skip(sk.Err) })
	if err := errors.Join(listErr, takeErr); err != nil {
		return nil, err
	}
	if err := rv.mark(); err != nil {
		return nil, err
	}
	rv.sawBefore()
	return rv, nil
}

// skip counts a record that the run could not judge and leaves out, which keeps every review of the run open.
func (rv *review) skip(why error) {
	rv.skipped++
	if rv.skipWhy == nil {
		rv.skipWhy = why
	}
}

// newReviewPass is the carry's pass ([carryPass]) over the owed keys. A record is verified under the head's keys of its
// namespace and the dropped ones, so that a verified signer is told apart as a dropped key or one that the head keeps.
func newReviewPass(v sigdoc.Verifier, doc policydoc.Doc, drops []bundle.DroppedKey) *carryPass {
	pass := newCarryPass(v, bundle.CarryChange{Tenant: doc.Tenant, Dropped: drops})
	for _, ns := range bundle.RecordNamespaces() {
		pass.keys[ns], _ = policydoc.RecordKeys(doc, ns)
	}
	for _, d := range drops {
		ns := recordNamespaceOf(d.Role)
		pass.keys[ns] = append(slices.Clip(pass.keys[ns]), d.Key)
	}
	admins, _ := policydoc.RecordKeys(doc, bundle.NamespaceRevokeOwner)
	blobs := make(map[string]bool, len(admins))
	for _, k := range admins {
		blobs[string(k.Marshal())] = true
	}
	pass.admins = map[string]map[string]bool{bundle.NamespaceRevokeOwner: blobs}
	return pass
}

func storedSeq(recs []bundle.Stored) iter.Seq2[bundle.Stored, error] {
	return func(yield func(bundle.Stored, error) bool) {
		for _, st := range recs {
			if !yield(st, nil) {
				return
			}
		}
	}
}

// openServers sets rv.open: a review is open on a server until the grants document of its host's last accepted report lacks
// the dropped key in its role. A report or document that can't be read, or that does not hash to what the report names,
// leaves the server open, because only a host's own word closes it.
func (rv *review) openServers(ctx context.Context, paths localstate.Paths) error {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return err
	}
	reported := make(map[string]*bundle.Grants, len(rv.servers))
	for _, server := range rv.servers {
		reported[server] = rv.reportedGrants(ctx, store, server)
	}
	rv.open = make([][]string, len(rv.drops))
	for i, d := range rv.drops {
		if len(policydoc.SignersOfRole(rv.doc, d.Role, []ssh.PublicKey{d.Key})) > 0 {
			continue
		}
		for _, server := range rv.servers {
			if g := reported[server]; g == nil || bundle.RoleSigners(*g, d.Role, []ssh.PublicKey{d.Key}) > 0 {
				rv.open[i] = append(rv.open[i], server)
			}
		}
	}
	return nil
}

func (rv *review) reportedGrants(ctx context.Context, store hosts.Hosts, server string) *bundle.Grants {
	host, recorded := store[server]
	kept := host.KeyDoc
	if !recorded {
		kept = rv.r.s.HostKeyDocs[server]
	}
	report, _, err := enrol.ReadReport(ctx, enrol.KeyDocRead{
		Service: rv.r.service, Tenant: rv.r.s.Tenant, Host: server, Read: rv.r.read.Read, Verifier: rv.r.verifier, Head: rv.doc, Kept: kept, Now: rv.now,
	})
	if err != nil || report.Hash == "" {
		return nil
	}
	entry, ok, err := coordinator.GetGrantsAt(ctx, rv.r.service, rv.r.s.Tenant, rv.r.read.Read, server, report.Hash)
	if err != nil || !ok || bundle.RecordID(entry.GetObject()) != report.Hash {
		return nil
	}
	draft, err := bundle.ParseDraft(bundle.KindGrants, entry.GetObject())
	if err != nil {
		return nil
	}
	g, _ := draft.DraftGrants()
	return &g
}

// servedDocs is the served grants document of each head server whose served root ties to the head's version. A server whose
// chain can't be followed, or that ties to another version, has none, and the review takes its records there.
func (rv *review) servedDocs(ctx context.Context, paths localstate.Paths) (map[string]*bundle.Grants, error) {
	r := rv.r
	reader := servedReaderOver(r.verifier, r.service, r.s, r.read.Read, rv.doc)
	heads, _, err := r.p.servedHeads(ctx, paths, r.service, r.s, r.read.Read, reader, rv.servers)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*bundle.Grants, len(heads))
	for server, h := range heads {
		if h.tied != rv.doc.Version {
			continue
		}
		top := h.root
		if len(h.run) > 0 {
			top = h.run[len(h.run)-1]
		}
		out[server] = &top.grants
	}
	return out, nil
}

func heldRetires(owner, tenant string) (map[string]bool, error) {
	recs, _, err := held.Unposted(owner, tenant)
	if err != nil {
		return nil, fmt.Errorf("the revocations that this device holds could not be read: %w", err)
	}
	out := map[string]bool{}
	for _, rec := range recs {
		env, err := wire.Parse(rec.Line)
		if err != nil {
			continue
		}
		for _, id := range retiresOf(&commonv1.Entry{Object: env.Object, Sigs: env.Sigs}) {
			out[id] = true
		}
	}
	return out, nil
}

// retiredOn is the IDs that a retire of the pass ends on server under the server's grants document
// ([bundle.RetirementsFrom]). It is none where the tool lacks that document or the walk refuses its records, so every record
// is taken: that costs the owner a prompt and never hides one.
func (rv *review) retiredOn(server string) map[string]bool {
	if ended, ok := rv.retired[server]; ok {
		return ended
	}
	ended := map[string]bool{}
	if g := rv.served[server]; g != nil {
		rs, err := bundle.RetirementsFrom(*g, storedSeq(rv.pass.records))
		if err == nil {
			for _, ret := range rs {
				ended[ret.Target] = true
			}
		}
	}
	rv.retired[server] = ended
	return ended
}

func (rv *review) takenOn(id string, rev bundle.Revocation) []string {
	var on []string
	for _, server := range rv.servers {
		if (rev.Scope == names.ScopeTenant || rev.Scope == names.ScopeServerPrefix+server) && !rv.retiredOn(server)[id] {
			on = append(on, server)
		}
	}
	return on
}

func (rv *review) take(rec bundle.ListedRecord) error {
	on := rv.takenOn(rec.ID, rec.Rev)
	if len(on) == 0 {
		return nil
	}
	x := &reviewed{retiredRecord: retiredRecord{id: rec.ID, rev: rec.Rev, servers: rv.servers, on: on}, raw: rv.pass.entries[rec.ID].GetObject()}
	stays, err := rv.price(x)
	if err != nil {
		return fmt.Errorf("the record %s can't be priced, so nothing was retired: %w", rec.ID, err)
	}
	switch {
	case rec.Cosigned:
		x.retire = retireCosigned
	case stays:
		x.retire = retireStays
	case rv.held[rec.ID]:
		x.retire = retireSigned
	default:
		x.retire = retireOffered
	}
	rv.records = append(rv.records, x)
	return nil
}

func (x *reviewed) setQuiet(i int) {
	if x.quiet == nil {
		x.quiet = map[int]bool{}
	}
	x.quiet[i] = true
}

func (x *reviewed) markOn(i int, servers ...string) {
	if x.marked == nil {
		x.marked = map[int][]string{}
	}
	x.marked[i] = slices.Compact(slices.Sorted(slices.Values(append(x.marked[i], servers...))))
}

// price reports whether x's record holds a retire, or a retire of it needs more than 1 admin signature or a recovery key on a
// server of x.on, which 1 device can't sign. For an owner record it lists, and does not headline, each entry that touches
// admin access, which the head stops.
func (rv *review) price(x *reviewed) (stays bool, err error) {
	owner := x.rev.Role == "owner"
	price, cut, admin, err := policydoc.RetireNeed(rv.doc, x.rev)
	if err != nil {
		return false, err
	}
	for i, a := range admin {
		if a && owner {
			x.setQuiet(i)
		}
	}
	stays = x.rev.Retire.Len() > 0 || price > 1 || cut
	for _, server := range x.on {
		g := rv.served[server]
		if stays || g == nil {
			continue
		}
		if price, cut, admin, err = bundle.RetireNeed(*g, x.rev); err != nil {
			return false, err
		}
		stays = price > 1 || cut
		for i, a := range admin {
			if a && owner {
				x.markOn(i, server)
			}
		}
	}
	return stays, nil
}

// mark marks an entry of a shown record on the servers where an owner record that the head's admin keys signed at its
// admin_threshold also holds it and no retire of the pass ends it. A server whose grants document the tool does not hold is
// never marked, because a headline left out is a revocation that ends unseen.
func (rv *review) mark() error {
	byID := map[string]*reviewed{}
	var listed []bundle.Stored
	for _, x := range rv.records {
		if x.retire == retireOffered {
			byID[x.id] = x
		}
	}
	for _, st := range rv.pass.records {
		if byID[st.ID] != nil {
			listed = append(listed, st)
		}
	}
	if len(listed) == 0 {
		return nil
	}
	for _, st := range rv.pass.records {
		if st.Namespace != bundle.NamespaceRevokeOwner || uint64(len(policydoc.SignersOfRole(rv.doc, "owner", st.Signers))) < rv.doc.AdminThreshold {
			continue
		}
		raw, err := st.Load()
		if err != nil {
			return err
		}
		draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, raw)
		if err != nil {
			continue
		}
		o, _ := draft.DraftRevocation()
		on := slices.DeleteFunc(rv.takenOn(st.ID, o), func(server string) bool { return rv.served[server] == nil })
		if _, cut, _, err := policydoc.RetireNeed(rv.doc, o); o.Add.Len() == 0 || len(on) == 0 || cut || err != nil {
			continue
		}
		originals, err := policydoc.CarriedOriginals(rv.doc, o, listed, len(rv.servers))
		if err != nil {
			return fmt.Errorf("the owner record %s can't be matched to the records that it keeps, so nothing was retired: %w", st.ID, err)
		}
		for _, id := range originals {
			if x := byID[id]; x != nil {
				x.markFrom(o, on)
			}
		}
	}
	return nil
}

// markFrom marks each entry of x that the owner record o also holds on on, the servers where o acts. An o of tenant scope
// also keeps the entry on every server enrolled later, so when it acts on every server where the review takes x, the entry
// is listed and not headlined.
func (x *reviewed) markFrom(o bundle.Revocation, on []string) {
	held := map[bundle.Target]bool{}
	for _, t := range o.Add.All() {
		held[t] = true
	}
	everywhere := o.Scope == names.ScopeTenant && !slices.ContainsFunc(x.on, func(s string) bool { return !slices.Contains(on, s) })
	for i, t := range x.rev.Add.All() {
		switch {
		case !held[t]:
		case everywhere:
			x.setQuiet(i)
		default:
			x.markOn(i, on...)
		}
	}
}

func (rv *review) sawBefore() {
	shown := make(map[string][]string, len(rv.owed.Shown))
	for _, s := range rv.owed.Shown {
		shown[s.ID] = s.Servers
	}
	for _, x := range rv.records {
		before, ok := shown[x.id]
		x.earlier = ok && x.retire == retireOffered && !slices.ContainsFunc(x.on, func(s string) bool { return !slices.Contains(before, s) })
	}
}
