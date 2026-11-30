package bundle

import (
	"bytes"
	"cmp"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ident is what an entry revokes, without its expiry. [Revoke] lists a thing once however many entries name it.
type ident struct {
	kind               targetKind
	key, ca            string
	serial             uint64
	id                 string
	principal, command string
}

func (it item) ident() ident {
	return ident{it.kind, blob(it.key), blob(it.ca), it.serial, it.id, it.principal, it.command}
}

// expiryGrace is how long after its not_after an entry still counts, by the host's high-water mark of the time it has
// seen. The host's clock can be wrong and a certificate's expiry is signed in advance, so the entry outlives the
// certificate by a week.
const expiryGrace = 7 * 24 * 3600

func (it item) expired(now time.Time) bool {
	return it.notAfter > 0 && now.Unix() > it.notAfter+expiryGrace
}

type activeItem struct {
	rec *Record
	i   int
}

func (a activeItem) item() item { return a.rec.items[a.i] }

// need is how many admin keys the entry needs: admin_threshold for an entry that touches admin access, and 1 for the rest,
// and the price of a retire of its record is the largest of these. It is read from the document at each use and never from
// the one that the record was admitted under, so a rise of admin_threshold also raises what retires a held record.
func (s scope) need(it item) int {
	if it.kind == tKey {
		if !s.privileged(it.key) {
			return 1
		}
	} else if !s.touchesAdmin(it) {
		return 1
	}
	return s.threshold()
}

func (s scope) threshold() int { return max(1, int(s.g.AdminThreshold)) } //nolint:gosec // the threshold is at most 15

func active(s scope, recs []Record, now time.Time) []activeItem {
	var out []activeItem
	w, _ := newWalk(s, sliceSource{s.g, recs})
	_ = w.active(now, func(a activeItem) bool { out = append(out, a); return true })
	return out
}

// Spent reports whether rec has left storage and the digest by expiry: it has an add entry, every one carries
// `not_after`, and each is more than 7 days past hwm. A record that holds a retire is never spent, since dropping it
// would bring back what it ended.
func Spent(rec Revocation, hwm time.Time) bool {
	if rec.Add.Len() == 0 || rec.Retire.Len() > 0 {
		return false
	}
	for _, t := range rec.Add.All() {
		if t.NotAfter <= 0 || hwm.Unix() <= t.NotAfter+expiryGrace {
			return false
		}
	}
	return true
}

// Retirable returns the IDs, in order, of the records of recs for the server of g that have nothing left in force by the
// high-water mark now: every entry has expired. The answer is for the 1 server of g, so the caller must ask for every
// server in a record's scope and propose only the records that every one of them lists.
func Retirable(g Grants, recs []Record, now time.Time) []string {
	var mine []Record
	for _, r := range recs {
		if r.rev.AppliesTo(g) {
			mine = append(mine, r)
		}
	}
	s := newScope(g)
	w, _ := newWalk(s, sliceSource{g, mine})
	live := map[string]bool{}
	_ = w.active(now, func(a activeItem) bool { live[a.rec.id] = true; return true })
	var out []string
	for _, r := range mine {
		if !live[r.id] && !w.retired(r.id) && r.rev.Retire.Len() == 0 {
			out = append(out, r.id)
		}
	}
	slices.Sort(out)
	return out
}

type CertSerial struct {
	CA     ssh.PublicKey
	Serial uint64
}

type CertID struct {
	CA ssh.PublicKey
	ID string
}

type caPrincipal struct {
	ca        ssh.PublicKey
	principal string
}

type caLine struct {
	ca                 ssh.PublicKey
	principal, command string
}

// Revoked is what the active entries of a server's records take away, in an order that does not depend on the order of
// the records, so that 2 hosts with the same records render the same KRL. Its lists hold each thing once.
type Revoked struct {
	keys       []ssh.PublicKey
	serials    []CertSerial
	ids        []CertID
	principals []caPrincipal
	lines      []caLine
	skipped    []Skipped
	// skippedThings are what the render skipped and did not take from another entry, each thing once. A thing of the prior
	// set that [RevokeAround] skipped is here too, and has no Skipped entry.
	skippedThings []item
	things        map[ident]thingFacts
	taken         map[ident]bool
	quarantined   []string
}

type thingFacts struct {
	notAfter int64
	marked   bool
}

// add puts it in r's set, marked when any entry marks it and with the latest of their not_after, or none when any has
// none. A skipped thing stays in the set, so that a later render under a document that does not skip it revokes it.
func (r *Revoked) add(it item, marked, skipped bool) {
	k := markOf(it)
	f, seen := r.things[k]
	if !seen || f.notAfter != 0 && it.notAfter != 0 {
		f.notAfter = max(f.notAfter, it.notAfter)
	} else {
		f.notAfter = 0
	}
	f.marked = f.marked || marked
	r.things[k] = f
	switch id := it.ident(); {
	case skipped:
		r.skippedThings = append(r.skippedThings, it)
	case !r.taken[id]:
		r.taken[id] = true
		r.list(it)
		if it.kind == tKey {
			if twin := twinOf(it.key); twin != nil {
				r.keys = append(r.keys, twin)
			}
		}
	}
}

type listed struct{ keys, serials, ids, principals, lines, skipped int }

func (r *Revoked) listed() listed {
	return listed{len(r.keys), len(r.serials), len(r.ids), len(r.principals), len(r.lines), len(r.skippedThings)}
}

// cut drops what r listed after n, and every mark and not_after, since what a set gave cannot be told from what a record
// gave, for a render that took things from a set that then failed to read.
func (r *Revoked) cut(n listed) {
	r.keys, r.serials, r.ids = r.keys[:n.keys], r.serials[:n.serials], r.ids[:n.ids]
	r.principals, r.lines, r.skippedThings = r.principals[:n.principals], r.lines[:n.lines], r.skippedThings[:n.skipped]
	r.things, r.taken = nil, nil
}

func (r *Revoked) size() int {
	return len(r.keys) + len(r.serials) + len(r.ids) + len(r.principals) + len(r.lines) + len(r.skippedThings)
}

func (r *Revoked) list(it item) {
	switch it.kind {
	case tKey:
		r.keys = append(r.keys, it.key)
	case tSerial:
		r.serials = append(r.serials, CertSerial{it.ca, it.serial})
	case tID:
		r.ids = append(r.ids, CertID{it.ca, it.id})
	case tPrincipal:
		r.principals = append(r.principals, caPrincipal{it.ca, it.principal})
	case tLine:
		r.lines = append(r.lines, caLine{it.ca, it.principal, it.command})
	}
}

func (r *Revoked) sortLists() {
	r.keys = sortedBy(r.keys, keyOrder)
	r.serials, r.ids = sortedBy(r.serials, serialOrder), sortedBy(r.ids, idOrder)
	r.principals, r.lines = sortedBy(r.principals, principalOrder), sortedBy(r.lines, lineOrder)
	r.skippedThings = slices.DeleteFunc(sortedBy(r.skippedThings, itemOrder), func(it item) bool { return r.taken[it.ident()] })
}

func sortedBy[T any](s []T, order func(a, b T) int) []T {
	slices.SortFunc(s, order)
	return slices.CompactFunc(s, func(a, b T) bool { return order(a, b) == 0 })
}

// Thing is 1 thing of a render's revoked set, with its mark and its not_after. The set holds every thing that an active
// entry of the render names and every thing taken from the set before it, skipped or not, so that a later render that
// does not skip it revokes it.
type Thing struct {
	it     item
	marked bool
}

// markOf is what the mark of the thing that it revokes is kept by: a key by its secret, so that its twin and the forms
// that the document holds it in carry its mark, and every other thing by its identity.
func markOf(it item) ident {
	if it.kind == tKey {
		return ident{kind: tKey, key: sshsig.SecretID(it.key)}
	}
	return it.ident()
}

func (t Thing) Target() Target {
	if t.it.kind == tKey {
		return Target{Key: keyLine(t.it.key)}
	}
	return Target{CA: keyLine(t.it.ca), Serial: t.it.serial, ID: t.it.id, Principal: t.it.principal, Command: t.it.command,
		NotAfter: t.it.notAfter}
}

func (t Thing) Marked() bool { return t.marked }

// keyLine is k as an authorized_keys line with no comment, the 1 spelling that [names.KeyLine] reads back as k.
func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// ThingReader reads the things of a revoked set back from their entries, as [Thing.Target] gives them, and reuses the
// last CA that it parsed. The zero value is ready to use.
type ThingReader struct {
	line string
	key  ssh.PublicKey
}

// Thing is the thing that t names, with t's not_after and the mark marked. It refuses an entry that is none of the 5
// shapes, and a key or a CA that is not exactly 1 public key.
func (r *ThingReader) Thing(t Target, marked bool) (Thing, error) {
	it, err := itemOf(t, r.parse)
	if err != nil {
		return Thing{}, err
	}
	it.notAfter = t.NotAfter
	return Thing{it, marked}, nil
}

func (r *ThingReader) parse(line string) (ssh.PublicKey, error) {
	if r.key == nil || line != r.line {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, err
		}
		r.line, r.key = line, k
	}
	return r.key, nil
}

// RevokedSet is a revoked set as its reader gives it, 1 thing at a time. Its things are good only once it has ended with
// no error, because a reader that checks a digest gives the digest's error last.
type RevokedSet iter.Seq2[Thing, error]

// Things is r's revoked set: what r revokes, by kind and in the order of r's lists, and then what it skipped, each
// thing once with its mark and its not_after. It reads r's own lists, so a caller that writes the set out holds no copy
// of it.
func (r Revoked) Things() iter.Seq[Thing] {
	return func(yield func(Thing) bool) {
		for _, l := range r.byKind() {
			for i := range l.n {
				if !yield(r.thing(l.at(i))) {
					return
				}
			}
		}
		for _, it := range r.skippedThings {
			if !yield(r.thing(it)) {
				return
			}
		}
	}
}

// thing is it as a thing of r's set, with the mark and the not_after that the set holds of it, and not those of the
// entry that a skipped thing came from.
func (r Revoked) thing(it item) Thing {
	f := r.things[markOf(it)]
	it.notAfter, it.need = f.notAfter, 0
	return Thing{it, f.marked}
}

type kindList struct {
	kind targetKind
	n    int
	at   func(i int) item
}

func (r Revoked) byKind() []kindList {
	return []kindList{
		{tKey, len(r.keys), func(i int) item { return item{kind: tKey, key: r.keys[i]} }},
		{tSerial, len(r.serials), func(i int) item { s := r.serials[i]; return item{kind: tSerial, ca: s.CA, serial: s.Serial} }},
		{tID, len(r.ids), func(i int) item { id := r.ids[i]; return item{kind: tID, ca: id.CA, id: id.ID} }},
		{tPrincipal, len(r.principals), func(i int) item {
			p := r.principals[i]
			return item{kind: tPrincipal, ca: p.ca, principal: p.principal}
		}},
		{tLine, len(r.lines), func(i int) item {
			l := r.lines[i]
			return item{kind: tLine, ca: l.ca, principal: l.principal, command: l.command}
		}},
	}
}

func itemOrder(a, b item) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	switch a.kind {
	case tKey:
		return keyOrder(a.key, b.key)
	case tSerial:
		return serialOrder(CertSerial{a.ca, a.serial}, CertSerial{b.ca, b.serial})
	case tID:
		return idOrder(CertID{a.ca, a.id}, CertID{b.ca, b.id})
	case tPrincipal:
		return principalOrder(caPrincipal{a.ca, a.principal}, caPrincipal{b.ca, b.principal})
	case tLine:
		return lineOrder(caLine{a.ca, a.principal, a.command}, caLine{b.ca, b.principal, b.command})
	}
	return 0
}

// SetQuery is what admission asks a revoked set about: the things that the entries in force of the copies which replace
// quarantined records name. The zero value asks about nothing.
type SetQuery struct{ want map[ident]bool }

func (q *SetQuery) ask(r *Record, now time.Time) {
	if q.want == nil {
		q.want = map[ident]bool{}
	}
	for _, it := range r.items {
		if !it.expired(now) {
			q.want[markOf(it)] = true
		}
	}
}

// SetIndex is the part of a revoked set that a [SetQuery] asked about, as admission reads it: whether the set revokes
// what an entry revokes. The zero value holds nothing.
type SetIndex struct{ in map[ident]bool }

// IndexSet reads set to its end, 1 thing at a time, and keeps only the things that q asks about, so that it never holds
// the set. A set that does not read gives the zero SetIndex and its error, so that nothing of it is used.
func IndexSet(set RevokedSet, q SetQuery) (SetIndex, error) {
	in := map[ident]bool{}
	for th, err := range set {
		if err != nil {
			return SetIndex{}, err
		}
		if k := markOf(th.it); q.want[k] {
			in[k] = true
		}
	}
	return SetIndex{in}, nil
}

func (x SetIndex) holds(it item) bool { return x.in[markOf(it)] }

// covers reports whether r, which replaces a quarantined copy, adds nothing to what the live generation revokes. Only
// such a copy is exempt from the cap on entries in force and the safety net, so that a quarantined copy is never a way
// past the cap.
func (x SetIndex) covers(r *Record, now time.Time) bool {
	for _, it := range r.items {
		if !it.expired(now) && !x.holds(it) {
			return false
		}
	}
	return true
}

// Quarantined are the IDs, in order, of the stored records that did not load or did not hash to their ID, which
// [RevokeAround] rendered around. It is empty for every other render.
func (r Revoked) Quarantined() []string { return slices.Clone(r.quarantined) }

// Keys are the keys for the KRL. A key entry revokes a secret, so each key is listed in both its plain and its FIDO twin
// form ([twinOf]), and in the form that the grants document holds it in.
func (r Revoked) Keys() []ssh.PublicKey { return slices.Clone(r.keys) }

func (r Revoked) Serials() []CertSerial { return slices.Clone(r.serials) }

func (r Revoked) IDs() []CertID { return slices.Clone(r.ids) }

// Skipped is an active entry that [Revoke] left out because of what g says now. The entry stays in its record, and
// applies again if g stops saying it.
type Skipped struct {
	Record string
	Index  int
	Why    string
}

// Skipped are the active entries that [Revoke] left out. A status shows each as a danger line, since a role revoked
// admin access that only a grants document under quorum may remove.
func (r Revoked) Skipped() []Skipped { return slices.Clone(r.skipped) }

// Revoke returns what the active entries of recs revoke on the server of g, by the host's high-water mark now. An entry
// for a key that is now an admin or break-glass key is left out and listed by [Revoked.Skipped] whoever signed it, and
// one for a certificate of an admin CA is too unless its owner record has g's admin_threshold of signatures.
func Revoke(g Grants, recs []Record, now time.Time) Revoked {
	out, _ := revoke(newScope(g), sliceSource{g, recs}, now, nil)
	return out
}

// RevokeAround is [RevokeFrom] for a host that quarantines the stored records that do not load or whose bytes do not hash
// to their ID. While any record is quarantined it also revokes each thing of prior's set whose not_after has not passed by
// now, so revocations leave only by expiry. No render may use a result returned with an error of the set or with
// [ErrRevokedFull], since it could widen access.
func RevokeAround(g Grants, recs iter.Seq2[Stored, error], now time.Time, prior func(quarantined []string) RevokedSet) (Revoked, error) {
	return revokeAround(g, recs, now, prior, MaxRevoked)
}

func revokeAround(g Grants, recs iter.Seq2[Stored, error], now time.Time, prior func(quarantined []string) RevokedSet, most int) (Revoked, error) {
	src := newStoredSource(newScope(g), recs)
	src.lenient = true
	var quarantined []string
	out, err := revoke(src.s, src, now, func() RevokedSet {
		// A walk reads the store more than once, and each read of a copy that does not load lists it.
		quarantined = slices.Compact(slices.Sorted(slices.Values(src.quarantined)))
		if len(quarantined) == 0 {
			return nil
		}
		return prior(quarantined)
	})
	out.quarantined = quarantined
	if n := out.size(); err == nil && n > most {
		err = fmt.Errorf("%w: it would hold %d things, past the %d that a generation keeps", ErrRevokedFull, n, most)
	}
	return out, err
}

// revoke returns an error of prior's set with what the walk revoked, and an error of the walk with the zero Revoked.
func revoke(s scope, src source, now time.Time, prior func() RevokedSet) (Revoked, error) {
	out := Revoked{things: map[ident]thingFacts{}, taken: map[ident]bool{}}
	w, err := newWalk(s, src)
	if err != nil {
		return Revoked{}, err
	}
	err = w.active(now, func(a activeItem) bool {
		it := a.item()
		why := s.skip(it, s.exempt(a.rec, it))
		if why != "" {
			out.skipped = append(out.skipped, Skipped{a.rec.id, a.i, why})
		}
		out.add(it, s.marks(a.rec, it), why != "")
		return true
	})
	if err != nil {
		return Revoked{}, err
	}
	var perr error
	if prior != nil {
		perr = out.takeSet(s, prior(), now)
	}
	out.addDocumentForms(s.g)
	out.sortLists()
	out.taken = nil
	slices.SortFunc(out.skipped, func(a, b Skipped) int { return cmp.Or(cmp.Compare(a.Record, b.Record), cmp.Compare(a.Index, b.Index)) })
	return out, perr
}

// takeSet takes each thing of set whose not_after has not passed by now. A set that fails to read takes nothing: r is
// cut back to what it listed before the set, and the set's error is returned.
func (r *Revoked) takeSet(s scope, set RevokedSet, now time.Time) error {
	if set == nil {
		return nil
	}
	before := r.listed()
	for th, err := range set {
		if err != nil {
			r.cut(before)
			return err
		}
		if !th.it.expired(now) {
			r.add(th.it, th.marked, s.skip(th.it, th.marked) != "")
		}
	}
	return nil
}

// addDocumentForms adds to r's keys every key of g that has the secret of a key that r revokes. The KRL matches a
// certificate's key by the encoding it was enrolled in, so a revoked key must be listed in every form the document holds
// it in.
func (r *Revoked) addDocumentForms(g Grants) {
	if len(r.keys) == 0 {
		return
	}
	forms := map[string][]ssh.PublicKey{}
	for _, k := range documentKeys(g) {
		forms[sshsig.SecretID(k)] = append(forms[sshsig.SecretID(k)], k)
	}
	for _, k := range r.keys[:len(r.keys):len(r.keys)] {
		r.keys = append(r.keys, forms[sshsig.SecretID(k)]...)
	}
}

// The orders of the lists of a [Revoked], which [revoke] sorts by and [Revoked.RevokesCert] searches by. A CA comes first
// and is ordered by its encoding.
func keyOrder(a, b ssh.PublicKey) int { return bytes.Compare(a.Marshal(), b.Marshal()) }

func serialOrder(a, b CertSerial) int {
	return cmp.Or(keyOrder(a.CA, b.CA), cmp.Compare(a.Serial, b.Serial))
}

func idOrder(a, b CertID) int { return cmp.Or(keyOrder(a.CA, b.CA), cmp.Compare(a.ID, b.ID)) }

func principalOrder(a, b caPrincipal) int {
	return cmp.Or(keyOrder(a.ca, b.ca), cmp.Compare(a.principal, b.principal))
}

func lineOrder(a, b caLine) int {
	return cmp.Or(keyOrder(a.ca, b.ca), cmp.Compare(a.principal, b.principal), cmp.Compare(a.command, b.command))
}

// CertQuery is a certificate that a CA is about to sign, as [Revoked.RevokesCert] reads it. CA and Key must not be nil.
type CertQuery struct {
	CA, Key                ssh.PublicKey
	Serial                 uint64
	ID, Principal, Command string
}

// RevokesCert reports whether r takes away the certificate q, at least as the KRL that r renders refuses it, so a CA can ask
// before it signs. A key is matched by its secret, so a revocation of either form of a key takes both.
func (r Revoked) RevokesCert(q CertQuery) bool {
	key, ca := sshsig.SecretID(q.Key), sshsig.SecretID(q.CA)
	for _, k := range r.keys {
		if s := sshsig.SecretID(k); s == key || s == ca {
			return true
		}
	}
	return holds(r.serials, CertSerial{q.CA, q.Serial}, serialOrder) ||
		holds(r.ids, CertID{q.CA, q.ID}, idOrder) ||
		holds(r.principals, caPrincipal{q.CA, q.Principal}, principalOrder) ||
		holds(r.lines, caLine{q.CA, q.Principal, q.Command}, lineOrder)
}

// Takes reports whether r takes the agent from g: a key entry on any of the agent's keys in g, or an ID entry under the
// routine CA that is the agent's name. It judges under g only, so a caller that must not miss a revocation runs it under
// each document that matters and treats the agent as taken when either says so.
func (r Revoked) Takes(g Grants, agent string) bool { return r.Taken(g)(agent) }

// Taken is [Revoked.Takes] for many agents under 1 document, reading g once. The function it returns may be called from
// several goroutines at once, and r and g must not change while it is in use.
func (r Revoked) Taken(g Grants) func(agent string) bool {
	whole := newScope(g)
	keysBySecret := make(map[string][]ssh.PublicKey, len(r.keys))
	for _, k := range r.keys {
		secret := sshsig.SecretID(k)
		keysBySecret[secret] = append(keysBySecret[secret], k)
	}
	idsByName := make(map[string][]CertID, len(r.ids))
	for _, id := range r.ids {
		idsByName[id.ID] = append(idsByName[id.ID], id)
	}
	return func(agent string) bool {
		s := whole.onlyAgent(agent)
		for secret := range s.agentSecrets {
			for _, k := range keysBySecret[secret] {
				if s.agentMay(item{kind: tKey, key: k}, caUnknown) {
					return true
				}
			}
		}
		for name := range s.agentNames {
			for _, id := range idsByName[name] {
				it := item{kind: tID, ca: id.CA, id: id.ID}
				if class, _ := s.classify(id.CA); class != caDelegate && s.agentMay(it, class) {
					return true
				}
			}
		}
		return false
	}
}

func holds[T any](sorted []T, x T, order func(a, b T) int) bool {
	_, found := slices.BinarySearchFunc(sorted, x, order)
	return found
}

func documentKeys(g Grants) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, l := range []List[string]{g.AdminKeys, g.ReadKeys, g.SyncKeys, g.BreakGlass, NewList(g.RoutineCA, g.NarrowingKey)} {
		out = append(out, keysOf(l)...)
	}
	for a := range g.Agents.All() {
		out = append(out, keysOf(a.Value.Keys)...)
	}
	for d := range g.Delegations.All() {
		out = append(out, keysOf(d.Value.Keys)...)
	}
	return out
}

type lost struct {
	principals map[string]bool
	lines      map[[2]string]bool
}

func (l *lost) add(principal, command string) {
	if command == "" {
		l.principals[principal] = true
		return
	}
	l.lines[[2]string{principal, command}] = true
}

func (l *lost) has(principal, command string) bool {
	return l.principals[principal] || l.lines[[2]string{principal, command}]
}

// Subtract returns g without what r revokes of the lines the renderer writes. An entry under a CA that g does not hold removes nothing while g lacks that CA, and removes again
// if g holds it again, since a rotation never ends an entry.
func (r Revoked) Subtract(g Grants) Grants {
	s := newScope(g)
	gone := map[string]bool{}
	for _, k := range r.keys {
		gone[sshsig.SecretID(k)] = true
	}
	notGone := func(line string) bool { return !gone[secretOf(line)] }

	routine, admin := &lost{map[string]bool{}, map[[2]string]bool{}}, &lost{map[string]bool{}, map[[2]string]bool{}}
	delegated := map[string]*lost{}
	for d := range g.Delegations.All() {
		delegated[d.Name] = &lost{map[string]bool{}, map[[2]string]bool{}}
	}
	apply := func(ca ssh.PublicKey, principal, command string) {
		switch class, id := s.classify(ca); class {
		case caRoutine:
			routine.add(principal, command)
		case caAdmin:
			admin.add(principal, command)
		case caDelegate:
			delegated[id].add(principal, command)
		case caUnknown:
		}
	}
	for _, p := range r.principals {
		apply(p.ca, p.principal, "")
	}
	for _, l := range r.lines {
		apply(l.ca, l.principal, l.command)
	}

	routineGone := gone[secretOf(g.RoutineCA)]
	delegationGone := map[string]bool{}
	out := g
	if routineGone {
		out.RoutineCA = ""
	}
	out.AdminKeys = filterList(g.AdminKeys, notGone)
	out.BreakGlass = filterList(g.BreakGlass, notGone)
	out.Delegations = mapEntries(g.Delegations, func(name string, d Delegation) Delegation {
		d.Keys = filterList(d.Keys, notGone)
		delegationGone[name] = d.Keys.Len() == 0
		return d
	})
	out.Accounts = mapEntries(g.Accounts, func(_ string, a Account) Account {
		a.AdminPrincipals = filterList(a.AdminPrincipals, func(p string) bool { return !admin.principals[p] })
		a.RoutinePrincipals = filterList(a.RoutinePrincipals, func(p string) bool { return !routineGone && !routine.principals[p] })
		a.Delegated = mapEntries(a.Delegated, func(by string, l List[string]) List[string] {
			return filterList(l, func(p string) bool {
				d, held := delegated[by]
				return !routineGone && !delegationGone[by] && !routine.principals[p] && (!held || !d.principals[p])
			})
		})
		a.Bounded = filterList(a.Bounded, func(l Line) bool {
			if l.CA == "routine" {
				return !routineGone && !routine.has(l.Principal, l.Command)
			}
			d, ok := delegated[l.CA]
			return ok && !delegationGone[l.CA] && !d.has(l.Principal, l.Command)
		})
		return a
	})
	return out
}
