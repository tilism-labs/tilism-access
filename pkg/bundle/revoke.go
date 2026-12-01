package bundle

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type thing struct {
	kind     targetKind
	print    KeyPrint
	serial   uint64
	id       string
	named    [sha256.Size]byte
	notAfter int64
}

func thingOf(it item) thing {
	of := it.ca
	if it.kind == tKey {
		of = it.key
	}
	t := thing{kind: it.kind, print: PrintOf(of), serial: it.serial, id: it.id, notAfter: it.notAfter}
	switch it.kind {
	case tPrincipal:
		t.named = PrincipalDigest(it.principal)
	case tLine:
		t.named = LineDigest(it.principal, it.command)
	case tKey, tSerial, tID:
	}
	return t
}

// PrincipalDigest is what a revoked set keeps of a principal: the SHA-256 digest of its bytes, so that a principal
// costs the set the same whatever its length.
func PrincipalDigest(principal string) [sha256.Size]byte { return sha256.Sum256([]byte(principal)) }

// LineDigest is the SHA-256 digest of the principal and the command encoded as 2 SSH strings in that order. Each string
// carries its length, so 2 lines that join to the same bytes have different digests.
func LineDigest(principal, command string) [sha256.Size]byte {
	return sha256.Sum256(ssh.Marshal(struct{ Principal, Command string }{principal, command}))
}

func (t thing) ident() thing {
	t.notAfter = 0
	return t
}

// expiryGrace is how long after its not_after an entry still counts, by the host's high-water mark of the time it has
// seen. The host's clock can be wrong and a certificate's expiry is signed in advance, so the entry outlives the
// certificate by a week.
const expiryGrace = 7 * 24 * 3600

func expiredBy(notAfter int64, now time.Time) bool {
	return notAfter > 0 && now.Unix() > notAfter+expiryGrace
}

func (it item) expired(now time.Time) bool { return expiredBy(it.notAfter, now) }

func (t thing) expired(now time.Time) bool { return expiredBy(t.notAfter, now) }

type activeItem struct {
	rec *Record
	i   int
}

func (a activeItem) item() item { return a.rec.items[a.i] }

// need is how many admin keys the entry needs: admin_threshold for an entry that touches admin access, and 1 for the rest,
// and the price of a retire of its record is the largest of these. It is read from the document at each use and never from
// the one that the record was admitted under, so a rise of admin_threshold also raises what retires a held record.
func (s scope) need(it item) int {
	if !s.touches(it) {
		return 1
	}
	return s.threshold()
}

func (s scope) touches(it item) bool {
	if it.kind == tKey {
		return s.privileged(it.secret())
	}
	return s.touchesAdmin(it)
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

// KeyForm is 1 form of a revoked key, for the KRL: its print, and the key itself, or nil for a form that the render
// carried from the set before it, which keeps no key.
type KeyForm struct {
	Print KeyPrint
	Key   ssh.PublicKey
}

type CertSerial struct {
	CA     KeyPrint
	Serial uint64
}

type CertID struct {
	CA KeyPrint
	ID string
}

type caNamed struct {
	ca    KeyPrint
	named [sha256.Size]byte
}

// Revoked is what the active entries of a server's records take away, in an order that does not depend on the order of
// the records, so that 2 hosts with the same records render the same KRL. Its lists hold each thing once, by its prints.
type Revoked struct {
	keys       []KeyForm
	serials    []CertSerial
	ids        []CertID
	principals []caNamed
	lines      []caNamed
	skipped    []Skipped
	// skippedThings are what the render skipped and did not take from another entry, each thing once. A thing of the prior
	// set that [RevokeAround] skipped is here too, and has no Skipped entry.
	skippedThings []thing
	things        map[thing]thingFacts
	taken         map[thing]bool
	quarantined   []string
}

type thingFacts struct {
	notAfter int64
	marked   bool
}

// add puts t in r's set, marked when any entry marks it and with the latest of their not_after, or none when any has
// none. A skipped thing stays in the set with the twin of a key beside it, since the set keeps no key bytes to make the
// twin from and a later render that does not skip it must revoke both forms.
func (r *Revoked) add(t thing, key ssh.PublicKey, marked, skipped bool) {
	k := markOf(t)
	f, seen := r.things[k]
	if !seen || f.notAfter != 0 && t.notAfter != 0 {
		f.notAfter = max(f.notAfter, t.notAfter)
	} else {
		f.notAfter = 0
	}
	f.marked = f.marked || marked
	r.things[k] = f
	twin, hasTwin := twinForm(key)
	switch id := t.ident(); {
	case skipped:
		r.skippedThings = append(r.skippedThings, t)
		if hasTwin {
			r.skippedThings = append(r.skippedThings, thing{kind: tKey, print: twin.Print})
		}
	case !r.taken[id]:
		r.taken[id] = true
		r.list(t, key)
		if hasTwin {
			r.taken[thing{kind: tKey, print: twin.Print}] = true
			r.keys = append(r.keys, twin)
		}
	}
}

func twinForm(key ssh.PublicKey) (KeyForm, bool) {
	if key == nil {
		return KeyForm{}, false
	}
	twin := twinOf(key)
	if twin == nil {
		return KeyForm{}, false
	}
	return KeyForm{PrintOf(twin), twin}, true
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

func (r *Revoked) list(t thing, key ssh.PublicKey) {
	switch t.kind {
	case tKey:
		r.keys = append(r.keys, KeyForm{t.print, key})
	case tSerial:
		r.serials = append(r.serials, CertSerial{t.print, t.serial})
	case tID:
		r.ids = append(r.ids, CertID{t.print, t.id})
	case tPrincipal:
		r.principals = append(r.principals, caNamed{t.print, t.named})
	case tLine:
		r.lines = append(r.lines, caNamed{t.print, t.named})
	}
}

func (r *Revoked) sortLists() {
	r.keys = sortedForms(r.keys)
	r.serials, r.ids = sortedBy(r.serials, serialOrder), sortedBy(r.ids, idOrder)
	r.principals, r.lines = sortedBy(r.principals, namedOrder), sortedBy(r.lines, namedOrder)
	r.skippedThings = slices.DeleteFunc(sortedBy(r.skippedThings, thingOrder), func(t thing) bool { return r.taken[t.ident()] })
}

func sortedBy[T any](s []T, order func(a, b T) int) []T {
	slices.SortFunc(s, order)
	return slices.CompactFunc(s, func(a, b T) bool { return order(a, b) == 0 })
}

// sortedForms is forms in the order of their fingerprints' bytes, each fingerprint once, with its key when any form of
// that fingerprint had one, so that a form that the set carried too is probed with its key.
func sortedForms(forms []KeyForm) []KeyForm {
	slices.SortFunc(forms, keyOrder)
	n := 0
	for _, f := range forms {
		if n > 0 && keyOrder(forms[n-1], f) == 0 {
			if forms[n-1].Key == nil {
				forms[n-1].Key = f.Key
			}
			continue
		}
		forms[n] = f
		n++
	}
	return forms[:n]
}

// Thing is 1 thing of a render's revoked set, with its mark and its not_after. The set holds every thing that an active
// entry of the render names and every thing taken from the set before it, skipped or not, so that a later render that does
// not skip it revokes it.
type Thing struct {
	t      thing
	marked bool
}

// markOf is what the mark of t is kept by: a key by its secret's digest, so that its twin and the forms that the document
// holds it in carry its mark, and every other thing by its identity.
func markOf(t thing) thing {
	if t.kind == tKey {
		return thing{kind: tKey, print: KeyPrint{Secret: t.print.Secret}}
	}
	return t.ident()
}

func (t Thing) Marked() bool { return t.marked }

// ThingLine is 1 thing of a revoked set as a host writes it, each digest as its 64 lower-case hexadecimal digits. It
// holds what the set keeps of a thing and nothing else.
type ThingLine struct {
	CA        string `bundle:"ca,omitempty"`
	ID        string `bundle:"id,omitempty"`
	Key       string `bundle:"key,omitempty"`
	Line      string `bundle:"line,omitempty"`
	Marked    bool   `bundle:"marked,omitempty"`
	NotAfter  int64  `bundle:"not_after,omitempty"`
	Principal string `bundle:"principal,omitempty"`
	Secret    string `bundle:"secret"`
	Serial    uint64 `bundle:"serial,omitempty,decimal"`
}

func (t Thing) Line() ThingLine {
	l := ThingLine{ID: t.t.id, Marked: t.marked, NotAfter: t.t.notAfter, Secret: hex.EncodeToString(t.t.print.Secret[:]), Serial: t.t.serial}
	switch fp, named := hex.EncodeToString(t.t.print.Fingerprint[:]), hex.EncodeToString(t.t.named[:]); t.t.kind {
	case tKey:
		l.Key = fp
	case tPrincipal:
		l.CA, l.Principal = fp, named
	case tLine:
		l.CA, l.Line = fp, named
	case tSerial, tID:
		l.CA = fp
	}
	return l
}

// ThingOf is the thing of l. It refuses with [ErrInvalid] a line that is none of the 5 shapes of an entry, that has a
// not_after before 1970, or whose digests are not 64 lower-case hexadecimal digits.
func ThingOf(l ThingLine) (Thing, error) {
	kind, err := l.shape()
	if err != nil {
		return Thing{}, err
	}
	if l.NotAfter < 0 {
		return Thing{}, refuse(ErrInvalid, "not_after %d is before 1970", l.NotAfter)
	}
	var p KeyPrint
	if err := readDigest(&p.Fingerprint, cmp.Or(l.Key, l.CA)); err != nil {
		return Thing{}, fmt.Errorf("the fingerprint: %w", err)
	}
	if err := readDigest(&p.Secret, l.Secret); err != nil {
		return Thing{}, fmt.Errorf("the secret: %w", err)
	}
	t := thing{kind: kind, print: p, serial: l.Serial, id: l.ID, notAfter: l.NotAfter}
	if named := cmp.Or(l.Principal, l.Line); named != "" {
		if err := readDigest(&t.named, named); err != nil {
			return Thing{}, fmt.Errorf("the principal or the line: %w", err)
		}
	}
	return Thing{t, l.Marked}, nil
}

// shape is the kind of thing that l is, with a line's digest standing for both the principal and the command that it
// hashes, so that a thing holds at most 1 of a principal's digest and a line's.
func (l ThingLine) shape() (targetKind, error) {
	if l.Principal != "" && l.Line != "" {
		return 0, refuse(ErrInvalid, "a thing holds a principal's digest or a line's, not both")
	}
	return Target{CA: l.CA, Command: l.Line, ID: l.ID, Key: l.Key, NotAfter: l.NotAfter, Principal: cmp.Or(l.Principal, l.Line), Serial: l.Serial}.shape()
}

func readDigest(d *[sha256.Size]byte, s string) error {
	if len(s) != hex.EncodedLen(sha256.Size) || strings.ToLower(s) != s {
		return refuse(ErrInvalid, "%s is not 64 lower-case hexadecimal digits", quote([]byte(s)))
	}
	if _, err := hex.Decode(d[:], []byte(s)); err != nil {
		return refuse(ErrInvalid, "%s is not 64 lower-case hexadecimal digits", quote([]byte(s)))
	}
	return nil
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
		for _, t := range r.skippedThings {
			if !yield(r.thing(t)) {
				return
			}
		}
	}
}

// thing is t as a thing of r's set, with the mark and the not_after that the set holds of it, and not those of the entry
// that a skipped thing came from.
func (r Revoked) thing(t thing) Thing {
	f := r.things[markOf(t)]
	t.notAfter = f.notAfter
	return Thing{t, f.marked}
}

type kindList struct {
	n  int
	at func(i int) thing
}

func (r Revoked) byKind() []kindList {
	return []kindList{
		{len(r.keys), func(i int) thing { return thing{kind: tKey, print: r.keys[i].Print} }},
		{len(r.serials), func(i int) thing { s := r.serials[i]; return thing{kind: tSerial, print: s.CA, serial: s.Serial} }},
		{len(r.ids), func(i int) thing { id := r.ids[i]; return thing{kind: tID, print: id.CA, id: id.ID} }},
		{len(r.principals), func(i int) thing { p := r.principals[i]; return thing{kind: tPrincipal, print: p.ca, named: p.named} }},
		{len(r.lines), func(i int) thing { l := r.lines[i]; return thing{kind: tLine, print: l.ca, named: l.named} }},
	}
}

func thingOrder(a, b thing) int {
	return cmp.Or(cmp.Compare(a.kind, b.kind), a.print.compare(b.print), cmp.Compare(a.serial, b.serial), cmp.Compare(a.id, b.id),
		bytes.Compare(a.named[:], b.named[:]))
}

// SetQuery is what admission asks a revoked set about: the things that the entries in force of the copies which replace
// quarantined records name. The zero value asks about nothing.
type SetQuery struct{ want map[thing]bool }

func (q *SetQuery) ask(r *Record, now time.Time) {
	if q.want == nil {
		q.want = map[thing]bool{}
	}
	for _, it := range r.items {
		if !it.expired(now) {
			q.want[markOf(thingOf(it))] = true
		}
	}
}

// SetIndex is the part of a revoked set that a [SetQuery] asked about, as admission reads it: whether the set revokes
// what an entry revokes. The zero value holds nothing.
type SetIndex struct{ in map[thing]bool }

// IndexSet reads set to its end, 1 thing at a time, and keeps only the things that q asks about, so that it never holds the
// set. A set that does not read gives the zero SetIndex and its error, so that nothing of it is used.
func IndexSet(set RevokedSet, q SetQuery) (SetIndex, error) {
	in := map[thing]bool{}
	for th, err := range set {
		if err != nil {
			return SetIndex{}, err
		}
		if k := markOf(th.t); q.want[k] {
			in[k] = true
		}
	}
	return SetIndex{in}, nil
}

func (x SetIndex) holds(it item) bool { return x.in[markOf(thingOf(it))] }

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

// Keys are the key forms for the KRL, in the order of their fingerprints' bytes, each once. A key entry revokes a secret,
// so each key is listed in both its plain and its FIDO twin form ([twinOf]), and in the form that the grants document
// holds it in.
func (r Revoked) Keys() []KeyForm { return slices.Clone(r.keys) }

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
// now, so revocations leave only by expiry. No render may use a result returned with an error of the set or with a
// [*RevokedFullError], since it could widen access.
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
		err = &RevokedFullError{Things: n, Bound: most, Quarantined: len(quarantined) > 0}
	}
	return out, err
}

// revoke returns an error of prior's set with what the walk revoked, and an error of the walk with the zero Revoked.
func revoke(s scope, src source, now time.Time, prior func() RevokedSet) (Revoked, error) {
	out := Revoked{things: map[thing]thingFacts{}, taken: map[thing]bool{}}
	w, err := newWalk(s, src)
	if err != nil {
		return Revoked{}, err
	}
	err = w.active(now, func(a activeItem) bool {
		it := a.item()
		t := thingOf(it)
		why := s.skip(t, it.principal, s.exempt(a.rec, it))
		if why != "" {
			out.skipped = append(out.skipped, Skipped{a.rec.id, a.i, why})
		}
		var key ssh.PublicKey
		if it.kind == tKey {
			key = it.key
		}
		out.add(t, key, s.marks(a.rec, it), why != "")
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
	var principalOf func(thing) string
	before := r.listed()
	for th, err := range set {
		if err != nil {
			r.cut(before)
			return err
		}
		if th.t.expired(now) {
			continue
		}
		principal := ""
		if th.t.kind == tPrincipal || th.t.kind == tLine {
			if principalOf == nil {
				principalOf = documentPrincipals(s.g)
			}
			principal = principalOf(th.t)
		}
		r.add(th.t, nil, th.marked, s.skip(th.t, principal, th.marked) != "")
	}
	return nil
}

func documentPrincipals(g Grants) func(thing) string {
	byPrincipal, byLine := map[[sha256.Size]byte]string{}, map[[sha256.Size]byte]string{}
	for a := range g.Accounts.All() {
		lists := []List[string]{a.Value.AdminPrincipals, a.Value.RoutinePrincipals}
		for d := range a.Value.Delegated.All() {
			lists = append(lists, d.Value)
		}
		for _, l := range lists {
			for _, p := range l.All() {
				byPrincipal[PrincipalDigest(p)] = p
			}
		}
		for _, l := range a.Value.Bounded.All() {
			byPrincipal[PrincipalDigest(l.Principal)] = l.Principal
			byLine[LineDigest(l.Principal, l.Command)] = l.Principal
		}
	}
	return func(t thing) string {
		switch t.kind {
		case tPrincipal:
			return byPrincipal[t.named]
		case tLine:
			return byLine[t.named]
		case tKey, tSerial, tID:
		}
		return ""
	}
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
		forms[secretOfKey(k)] = append(forms[secretOfKey(k)], k)
	}
	for _, f := range r.keys[:len(r.keys):len(r.keys)] {
		for _, k := range forms[f.Print.secret()] {
			r.keys = append(r.keys, KeyForm{PrintOf(k), k})
		}
	}
}

// KeysByFingerprint are the keys of g by their fingerprints, since a revoked set names a CA by its fingerprint alone. A CA
// that g does not hold has no key here, and the render writes nothing for its things.
func KeysByFingerprint(g Grants) map[[sha256.Size]byte]ssh.PublicKey {
	out := map[[sha256.Size]byte]ssh.PublicKey{}
	for _, k := range documentKeys(g) {
		out[sha256.Sum256(k.Marshal())] = k
	}
	return out
}

// The orders of the lists of a [Revoked], which [revoke] sorts by and [Revoked.RevokesCert] searches by. A key and a CA
// are ordered by their fingerprints' bytes, and a CA comes first.
func keyOrder(a, b KeyForm) int { return a.Print.compare(b.Print) }

func serialOrder(a, b CertSerial) int {
	return cmp.Or(a.CA.compare(b.CA), cmp.Compare(a.Serial, b.Serial))
}

func idOrder(a, b CertID) int { return cmp.Or(a.CA.compare(b.CA), cmp.Compare(a.ID, b.ID)) }

func namedOrder(a, b caNamed) int {
	return cmp.Or(a.ca.compare(b.ca), bytes.Compare(a.named[:], b.named[:]))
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
	key, ca := secretOfKey(q.Key), PrintOf(q.CA)
	for _, k := range r.keys {
		if s := k.Print.secret(); s == key || s == ca.secret() {
			return true
		}
	}
	return holds(r.serials, CertSerial{ca, q.Serial}, serialOrder) ||
		holds(r.ids, CertID{ca, q.ID}, idOrder) ||
		holds(r.principals, caNamed{ca, PrincipalDigest(q.Principal)}, namedOrder) ||
		holds(r.lines, caNamed{ca, LineDigest(q.Principal, q.Command)}, namedOrder)
}

// Takes reports whether r takes the agent from g: a key entry on any of the agent's keys in g, or an ID entry under the
// routine CA that is the agent's name. It judges under g only, so a caller that must not miss a revocation runs it under
// each document that matters and treats the agent as taken when either says so.
func (r Revoked) Takes(g Grants, agent string) bool { return r.Taken(g)(agent) }

// Taken is [Revoked.Takes] for many agents under 1 document, reading g once. The function it returns may be called from
// several goroutines at once, and r and g must not change while it is in use.
func (r Revoked) Taken(g Grants) func(agent string) bool {
	whole := newScope(g)
	revokedSecrets := make(map[string]bool, len(r.keys))
	for _, k := range r.keys {
		revokedSecrets[k.Print.secret()] = true
	}
	idsByName := make(map[string][]CertID, len(r.ids))
	for _, id := range r.ids {
		idsByName[id.ID] = append(idsByName[id.ID], id)
	}
	return func(agent string) bool {
		s := whole.onlyAgent(agent)
		for secret := range s.agentSecrets {
			if revokedSecrets[secret] && s.agentMay(tKey, secret, "", caUnknown) {
				return true
			}
		}
		for name := range s.agentNames {
			for _, id := range idsByName[name] {
				if class, _ := s.classifyPrint(id.CA.Fingerprint); class != caDelegate && s.agentMay(tID, "", id.ID, class) {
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

type lost struct{ principals, lines map[[sha256.Size]byte]bool }

func newLost() *lost { return &lost{map[[sha256.Size]byte]bool{}, map[[sha256.Size]byte]bool{}} }

// hasPrincipal is whether l takes principal. It hashes principal only when l takes some principal, so that a render with
// no principal entry hashes none of the document's.
func (l *lost) hasPrincipal(principal string) bool {
	return len(l.principals) > 0 && l.principals[PrincipalDigest(principal)]
}

func (l *lost) has(principal, command string) bool {
	return l.hasPrincipal(principal) || len(l.lines) > 0 && l.lines[LineDigest(principal, command)]
}

// Subtract returns g without what r revokes of the lines the renderer writes. An entry under a CA that g does not hold
// removes nothing while g lacks that CA, and removes again if g holds it again, since a rotation never ends an entry.
func (r Revoked) Subtract(g Grants) Grants {
	s := newScope(g)
	gone := map[string]bool{}
	for _, k := range r.keys {
		gone[k.Print.secret()] = true
	}
	notGone := func(line string) bool { return !gone[secretOf(line)] }

	routine, admin := newLost(), newLost()
	delegated := map[string]*lost{}
	for d := range g.Delegations.All() {
		delegated[d.Name] = newLost()
	}
	lostUnder := func(ca KeyPrint) *lost {
		switch class, id := s.classifyPrint(ca.Fingerprint); class {
		case caRoutine:
			return routine
		case caAdmin:
			return admin
		case caDelegate:
			return delegated[id]
		case caUnknown:
		}
		return nil
	}
	for _, p := range r.principals {
		if l := lostUnder(p.ca); l != nil {
			l.principals[p.named] = true
		}
	}
	for _, n := range r.lines {
		if l := lostUnder(n.ca); l != nil {
			l.lines[n.named] = true
		}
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
		a.AdminPrincipals = filterList(a.AdminPrincipals, func(p string) bool { return !admin.hasPrincipal(p) })
		a.RoutinePrincipals = filterList(a.RoutinePrincipals, func(p string) bool { return !routineGone && !routine.hasPrincipal(p) })
		a.Delegated = mapEntries(a.Delegated, func(by string, l List[string]) List[string] {
			return filterList(l, func(p string) bool {
				d, held := delegated[by]
				return !routineGone && !delegationGone[by] && !routine.hasPrincipal(p) && (!held || !d.hasPrincipal(p))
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
