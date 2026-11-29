package publish

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// namedPerRecord is the most records that 1 owner record of a retire names, and a run keeps at most that many for each of
// its [recordsPerCall] owner records, so its memory is bounded. A list past the reader's cap, the host total, ends the
// retire with the drops still owed.
const namedPerRecord = 256

func (p Publisher) maxRetireRecords() int { return cmp.Or(p.retireRecordsOverride, recordsPerCall) }

// retireDropped retires, on 1 yes of the owner, the records that only a dropped read key or delegate key that this device owes
// signed. It never changes the publish's own result: a failure is said in 1 line and the drops stay owed.
func (p Publisher) retireDropped(ctx context.Context, paths localstate.Paths, s *keys.State) {
	if err := p.runRetire(ctx, paths, s); err != nil {
		say(p.Admin.Err, "tilism did not finish retiring the records of the keys that were dropped, which stay owed until the next tilism publish: %v\n", err)
	}
}

func (p Publisher) runRetire(ctx context.Context, paths localstate.Paths, s *keys.State) error {
	owed, err := loadOwed(paths.Owner)
	if err != nil {
		return err
	}
	pending := owed.pending()
	if len(pending) == 0 {
		return nil
	}
	if err := p.needTerminal("retiring the records of a key that was dropped", "tilism publish"); err != nil {
		return err
	}
	// 1 reader holds the answers of the whole run, because a reader of its own for each question would lose what the first
	// had read ahead.
	p.Admin.In = bufio.NewReader(p.Admin.In)
	r, err := p.openRetireRevocation(ctx, paths, s)
	if err != nil {
		return err
	}
	d, err := newDropRetire(r, pending)
	if err != nil {
		return err
	}
	if err := d.list(ctx); err != nil {
		return err
	}
	// A listing that left a record out may have left out the very record that a drop is owed for, so only a listing that judged
	// every record clears a drop.
	if paid := d.untouched(); len(paid) > 0 && d.skipped == 0 {
		owed = owed.without(paid)
		if err := owed.save(paths.Owner); err != nil {
			return err
		}
	}
	d.sayLeftOut(p.Admin.Err)
	d.sayKeptBack(p.Admin.Err)
	if len(d.chosen) == 0 {
		return nil
	}
	return p.offerRetire(ctx, paths, owed, d)
}

// openRetireRevocation uses the head that this device's owner state follows ([Publisher.StateHead]), so the run moves neither
// the follower nor the marks of a key that a revoke leaves. A head that is not that one, or that has lapsed, ends the run.
func (p Publisher) openRetireRevocation(ctx context.Context, paths localstate.Paths, s *keys.State) (revocation, error) {
	service, err := s.Service()
	if err != nil {
		return revocation{}, err
	}
	head, err := p.StateHead(ctx, paths, *s)
	if errors.Is(err, policydoc.ErrExpired) {
		err = fmt.Errorf("%w. %s", err, republishAdvice)
	}
	if err != nil {
		return revocation{}, err
	}
	read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return revocation{}, err
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return revocation{}, err
	}
	return revocation{p: p, owner: paths.Owner, service: service, s: s, read: read, head: head, verifier: v}, nil
}

// offerRetire asks the owner once for the run, with no as the default. A no signs nothing and marks the drops declined on
// this device, and a yes signs and posts each owner record, with the drops owed until a later run lists nothing for them.
func (p Publisher) offerRetire(ctx context.Context, paths localstate.Paths, owed owedRetires, d *dropRetire) error {
	groups, err := retireGroups(d.targets())
	if err != nil {
		return fmt.Errorf("nothing was signed: %w", err)
	}
	if limit := p.maxRetireRecords(); len(groups) > limit {
		for _, g := range groups[limit:] {
			d.waiting += len(g.ids)
		}
		groups = groups[:limit]
	}
	targets, retired := d.targetsOf(groups)
	text, err := describeRetires(retired)
	if err != nil {
		return err
	}
	say(p.Admin.Err, "The coordination service holds %d records that the keys below signed, and shows no signature by a key of the policy on them:\n", len(retired))
	for _, o := range d.touchedDrops() {
		k, _ := o.dropped()
		say(p.Admin.Err, "  %s key %s, dropped by policy version %d\n", o.Role, ssh.FingerprintSHA256(k.Key), o.Version)
	}
	say(p.Admin.Err, "A retire ends them, which gives back what they revoked:\n%s\n", text)
	if d.waiting > 0 {
		say(p.Admin.Err, "%d more records wait for the next tilism publish.\n", d.waiting)
	}
	switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), fmt.Sprintf("Retire these %d records in %d owner records?", len(retired), len(groups))); {
	case err != nil:
		return err
	case !yes:
		if err := owed.declining(d.touchedDrops()).save(paths.Owner); err != nil {
			return err
		}
		say(p.Admin.Out, "Nothing was signed, and this device won't ask about these keys again.\n")
		return nil
	}
	if err := d.r.postRetires(ctx, targets); err != nil {
		return err
	}
	say(p.Admin.Out, "Retired %d records in %d owner records. The next tilism publish lists again, and finishes what is left.\n", len(retired), len(groups))
	return nil
}

type listedTarget struct {
	rec bundle.ListedRecord
	raw []byte
}

type dropRetire struct {
	r   revocation
	doc policydoc.Doc
	now time.Time
	// pending are the owed entries, and dropped their keys in the same order. signedBy tests each key of dropped alone, by the
	// same index, so that [dropRetire.dropsOf] names which drops a record is owed to.
	pending  []owedDrop
	dropped  []bundle.DroppedKey
	signedBy []bundle.DroppedKeys
	// verifyKeys are the dropped keys of a namespace's role and the head's keys that sign in it, so that a verified signer is
	// told apart as a dropped key or one that the head keeps.
	verifyKeys map[string][]ssh.PublicKey

	touched map[int]bool
	chosen  []listedTarget
	waiting int
	skipped int
	skipWhy error
	// keptBack are the records that [dropRetire.carryOwnsIt] leaves in force. Their entries of pending stay owed and untouched, so
	// that a no to the offer does not decline a key whose records were never offered.
	keptBack int
	held     map[int]bool

	cur     candidate
	retired map[string]map[string]bool
	unnamed int
	owners  map[string][]ssh.PublicKey
	err     error
}

type candidate struct {
	id      string
	raw     []byte
	signers []ssh.PublicKey
}

func newDropRetire(r revocation, pending []owedDrop) (*dropRetire, error) {
	d := &dropRetire{r: r, doc: r.head.Doc(), now: r.p.Admin.Now(), pending: pending, touched: map[int]bool{}, held: map[int]bool{}, retired: map[string]map[string]bool{}, owners: map[string][]ssh.PublicKey{}}
	for _, o := range pending {
		k, err := o.dropped()
		if err != nil {
			return nil, err
		}
		d.dropped = append(d.dropped, k)
		d.signedBy = append(d.signedBy, bundle.NewDroppedKeys([]bundle.DroppedKey{k}))
	}
	d.verifyKeys = map[string][]ssh.PublicKey{}
	for _, ns := range []string{bundle.NamespaceRevokeAgent, bundle.NamespaceRevokeDelegated} {
		if dropped := d.droppedIn(ns); len(dropped) > 0 {
			keysOfHead, _ := policydoc.RecordKeys(d.doc, ns)
			d.verifyKeys[ns] = slices.Concat(keysOfHead, dropped)
		}
	}
	return d, nil
}

func (d *dropRetire) droppedIn(namespace string) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, k := range d.dropped {
		if (k.Role == "agent") == (namespace == bundle.NamespaceRevokeAgent) {
			out = append(out, k.Key)
		}
	}
	return out
}

// list reads the records in 1 streaming pass and keeps what the run retires. It stops at the first error with nothing
// kept, because a listing that can't finish would clear a drop that it did not look at.
func (d *dropRetire) list(ctx context.Context) error {
	err := policydoc.ListDroppedRecords(d.doc, d.dropped, d.candidates(ctx), d.now, func(rec bundle.ListedRecord) bool { return d.take(ctx, rec) }, func(sk bundle.SkippedRecord) { d.skip(sk.Err) })
	return errors.Join(err, d.err)
}

// skip counts a record that the run could not judge and leaves out, which keeps every drop of the run owed.
func (d *dropRetire) skip(why error) {
	d.skipped++
	if d.skipWhy == nil {
		d.skipWhy = why
	}
}

var errServerPastCap = errors.New("a record of a server that the policy does not name, past the servers that 1 run judges")

// take is the listing's callback for a record. A record that the carry owns is kept back before anything else, and one that
// a stored retire already ends is left alone, which lets a run that finds nothing left clear the drop.
func (d *dropRetire) take(ctx context.Context, rec bundle.ListedRecord) bool {
	if d.cur.id != rec.ID {
		d.err = fmt.Errorf("the listing took the record %s and not the one that was read", rec.ID)
		return false
	}
	drops := d.dropsOf(rec.Rev.Role, d.cur.signers)
	if d.carryOwnsIt(rec, drops) {
		d.keptBack++
		mark(d.held, drops)
		return true
	}
	ended, judged, err := d.endedUnder(ctx, serverOf(rec.Rev.Scope))
	switch {
	case err != nil:
		d.err = err
		return false
	case !judged:
		d.skip(errServerPastCap)
		return true
	case ended[rec.ID]:
		return true
	}
	mark(d.touched, drops)
	if len(d.chosen) == d.r.p.maxRetireRecords()*namedPerRecord {
		d.waiting++
		return true
	}
	d.chosen = append(d.chosen, listedTarget{rec: rec, raw: d.cur.raw})
	return true
}

// carryOwnsIt is whether only the carry may end the entries of rec: at an admin_threshold of 1 the carry of a read key's drop
// takes the entries that still act, so a retire would end them unseen. The client has no carry yet, so the whole record is
// left out, which is never less safe. This runs before [dropRetire.endedUnder], so such a drop stays owed.
func (d *dropRetire) carryOwnsIt(rec bundle.ListedRecord, drops []int) bool {
	return rec.Rev.Role == "agent" && slices.ContainsFunc(drops, func(i int) bool { return d.pending[i].AdminThreshold == 1 })
}

// serverOf is the server that a record of scope is judged for: "" for the tenant's, which only a retire of the tenant's scope
// ends.
func serverOf(scope string) string {
	server, _ := strings.CutPrefix(scope, names.ScopeServerPrefix)
	if scope == names.ScopeTenant {
		return ""
	}
	return server
}

func (d *dropRetire) dropsOf(role string, signers []ssh.PublicKey) []int {
	var out []int
	for i, drop := range d.signedBy {
		if drop.Signed(role, signers) {
			out = append(out, i)
		}
	}
	return out
}

func mark(set map[int]bool, drops []int) {
	for _, i := range drops {
		set[i] = true
	}
}

func (d *dropRetire) untouched() []owedDrop {
	var out []owedDrop
	for i, o := range d.pending {
		if !d.touched[i] && !d.held[i] {
			out = append(out, o)
		}
	}
	return out
}

func (d *dropRetire) touchedDrops() []owedDrop {
	var out []owedDrop
	for i, o := range d.pending {
		if d.touched[i] {
			out = append(out, o)
		}
	}
	return out
}

// targets are the records that the run keeps, for the owner records that retire them. They retire for the whole tenant, as
// every retire that tilism posts does.
func (d *dropRetire) targets() []retireTarget {
	out := make([]retireTarget, len(d.chosen))
	for i, c := range d.chosen {
		out[i] = retireTarget{Scope: names.ScopeTenant, Raw: c.raw}
	}
	return out
}

func (d *dropRetire) targetsOf(groups []retireGroup) ([]retireTarget, []retiredRecord) {
	byID := make(map[string]listedTarget, len(d.chosen))
	for _, c := range d.chosen {
		byID[c.rec.ID] = c
	}
	var targets []retireTarget
	var recs []retiredRecord
	for _, g := range groups {
		for i, id := range g.ids {
			targets = append(targets, retireTarget{Scope: g.scope, Raw: g.named[i]})
			recs = append(recs, retiredRecord{id: id, rev: byID[id].rec.Rev})
		}
	}
	return targets, recs
}

func (d *dropRetire) sayKeptBack(w io.Writer) {
	if d.keptBack > 0 {
		say(w, "%d records of a dropped read key were kept back, because at an admin_threshold of 1 only the carry may end them, and this tilism has no carry yet.\n", d.keptBack)
	}
}

func (d *dropRetire) sayLeftOut(w io.Writer) {
	if d.skipped > 0 {
		say(w, "%d records that the coordination service lists could not be judged and are left out, such as one of another tenant, one that does not read, or one of more servers than the policy names (the first: %v).\n", d.skipped, d.skipWhy)
	}
}

// candidates gives [policydoc.ListDroppedRecords] only signers whose signatures verified, since it takes Signers on trust. A
// check that does not run to a verdict ends the pass, because a record that could not be checked is not one that was found
// clean.
func (d *dropRetire) candidates(ctx context.Context) iter.Seq2[bundle.Stored, error] {
	return func(yield func(bundle.Stored, error) bool) {
		for e, err := range d.entries(ctx) {
			if err != nil {
				yield(bundle.Stored{}, err)
				return
			}
			ns, ok := namespaceOf(e)
			if !ok || len(d.verifyKeys[ns]) == 0 {
				continue
			}
			id := bundle.RecordID(e.GetObject())
			signers, err := d.verifiedSigners(ctx, e, ns, d.verifyKeys[ns])
			if err != nil {
				yield(bundle.Stored{}, err)
				return
			}
			if len(signers) == 0 {
				continue
			}
			raw := e.GetObject()
			d.cur = candidate{id: id, raw: raw, signers: signers}
			if !yield(bundle.Stored{ID: id, Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }}, nil) {
				return
			}
		}
	}
}

func (d *dropRetire) served(ctx context.Context) iter.Seq2[bundle.Stored, error] {
	return func(yield func(bundle.Stored, error) bool) {
		for e, err := range d.entries(ctx) {
			if err != nil {
				yield(bundle.Stored{}, err)
				return
			}
			ns, ok := namespaceOf(e)
			if !ok {
				continue
			}
			id := bundle.RecordID(e.GetObject())
			st := bundle.Stored{ID: id, Namespace: ns, Load: func() ([]byte, error) { return e.GetObject(), nil }}
			if ns == bundle.NamespaceRevokeOwner {
				signers, err := d.ownerSigners(ctx, e, id)
				if err != nil {
					yield(bundle.Stored{}, err)
					return
				}
				st.Signers = signers
			}
			if !yield(st, nil) {
				return
			}
		}
	}
}

func (d *dropRetire) ownerSigners(ctx context.Context, e *commonv1.Entry, id string) ([]ssh.PublicKey, error) {
	if signers, ok := d.owners[id]; ok {
		return signers, nil
	}
	admins, _ := policydoc.RecordKeys(d.doc, bundle.NamespaceRevokeOwner)
	signers, err := d.verifiedSigners(ctx, e, bundle.NamespaceRevokeOwner, admins)
	if err != nil {
		return nil, err
	}
	d.owners[id] = signers
	return signers, nil
}

// verifiedSigners are the keys of trusted whose signatures on e verify in namespace. A check that did not run to a verdict is
// an error that stops the run, and says that nothing was retired.
func (d *dropRetire) verifiedSigners(ctx context.Context, e *commonv1.Entry, namespace string, trusted []ssh.PublicKey) ([]ssh.PublicKey, error) {
	signers, err := verifiedSigners(ctx, d.r.verifier, e, namespace, trusted)
	if err != nil {
		return nil, fmt.Errorf("a signature on a record of the list could not be checked, so nothing was retired: %w", err)
	}
	return signers, nil
}

// verifiedSigners are the keys of trusted whose signatures on e verify in namespace under v. A refused signature gives none,
// and an error is only a check that did not run to a verdict ([didNotRun]), which stops the caller.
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

// endedUnder is the targets that a retire in the list already ends for server, under the head's keys. A target that the tool
// can't judge is listed again, which never hides an entry. A run judges at most the head's server count plus 1 servers that
// the head does not name, so its listings are bounded by the head, and past that judged is false and the caller skips the
// record.
func (d *dropRetire) endedUnder(ctx context.Context, server string) (ended map[string]bool, judged bool, err error) {
	if ended, ok := d.retired[server]; ok {
		return ended, true, nil
	}
	if _, named := d.doc.Hosts.Get(server); server != "" && !named {
		if d.unnamed > d.doc.Hosts.Len() {
			return nil, false, nil
		}
		d.unnamed++
	}
	rs, err := policydoc.RetirementsFrom(d.doc, server, d.served(ctx))
	switch {
	case didNotRun(ctx, err):
		return nil, false, fmt.Errorf("a retire of the list could not be checked, so nothing was retired: %w", err)
	case err != nil:
		d.retired[server] = nil
		return nil, true, nil //nolint:nilerr // a list that the walk refuses judges no target, so every target is listed again
	}
	ended = make(map[string]bool, len(rs))
	for _, r := range rs {
		ended[r.Target] = true
	}
	d.retired[server] = ended
	return ended, true, nil
}

func (d *dropRetire) entries(ctx context.Context) iter.Seq2[*commonv1.Entry, error] {
	return listedEntries(ctx, d.r.service, d.r.s.Tenant, d.r.read.Read, d.r.p.listCap())
}
