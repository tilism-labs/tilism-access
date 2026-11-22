package bundle

import (
	"bytes"
	"cmp"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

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

// content is everything an entry says except where it came from. An `of` copy shares a cap slot with its original only
// when the 2 have the same content, so a copy cannot claim an origin to hide a different entry.
type content struct {
	ident
	notAfter int64
}

func (it item) content() content { return content{it.ident(), it.notAfter} }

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

// need is how many admin keys a clear of the entry needs: admin_threshold for an entry that touches admin access, and 1
// for the rest. It is read from the document at each use and never from the one that the record was admitted under, so
// a rise of admin_threshold also raises what ends an entry already held.
func (s scope) need(it item) int {
	if it.kind == tKey {
		if secret := sshsig.SecretID(it.key); !s.adminSecrets[secret] && !s.breakGlassSecrets[secret] {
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

func retiredIDs(s scope, recs []Record) map[string]bool {
	w, _ := newWalk(s, sliceSource{s.g, recs})
	out := map[string]bool{}
	for _, r := range recs {
		if w.retired(r.id) {
			out[r.id] = true
		}
	}
	return out
}

// Spent reports whether rec has left storage and the digest by expiry: it has an add entry, every one carries
// `not_after`, and each is more than 7 days past hwm. A record that holds a clear or a retire is never spent, since
// dropping it would bring back what it ended.
func Spent(rec Revocation, hwm time.Time) bool {
	if rec.Add.Len() == 0 || rec.Clear.Len() > 0 || rec.Retire.Len() > 0 {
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
// high-water mark now: every entry has expired or been cleared. The answer is for the 1 server of g, so the caller must
// ask for every server in a record's scope and propose only the records that every one of them lists.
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
		if !live[r.id] && !w.retired(r.id) && r.rev.Clear.Len() == 0 && r.rev.Retire.Len() == 0 {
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
}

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
	out, _ := revoke(newScope(g), sliceSource{g, recs}, now)
	return out
}

func revoke(s scope, src source, now time.Time) (Revoked, error) {
	var out Revoked
	w, err := newWalk(s, src)
	if err != nil {
		return Revoked{}, err
	}
	g := s.g
	seen := map[ident]bool{}
	secrets := map[string]bool{}
	err = w.active(now, func(a activeItem) bool {
		it := a.item()
		if why := s.nowAdmin(a.rec, it); why != "" {
			out.skipped = append(out.skipped, Skipped{a.rec.id, a.i, why})
			return true
		}
		if seen[it.ident()] {
			return true
		}
		seen[it.ident()] = true
		switch it.kind {
		case tKey:
			out.keys = append(out.keys, it.key)
			if twin := twinOf(it.key); twin != nil {
				out.keys = append(out.keys, twin)
			}
			secrets[sshsig.SecretID(it.key)] = true
		case tSerial:
			out.serials = append(out.serials, CertSerial{it.ca, it.serial})
		case tID:
			out.ids = append(out.ids, CertID{it.ca, it.id})
		case tPrincipal:
			out.principals = append(out.principals, caPrincipal{it.ca, it.principal})
		case tLine:
			out.lines = append(out.lines, caLine{it.ca, it.principal, it.command})
		}

		return true
	})
	if err != nil {
		return Revoked{}, err
	}
	// A certificate carries its key as the key was enrolled, and the KRL matches it by that encoding, so a revoked key
	// is listed in every form the document holds it in as well.
	if len(secrets) > 0 {
		for _, k := range documentKeys(g) {
			if secrets[sshsig.SecretID(k)] {
				out.keys = append(out.keys, k)
			}
		}
	}
	slices.SortFunc(out.keys, keyOrder)
	out.keys = slices.CompactFunc(out.keys, func(a, b ssh.PublicKey) bool { return keyOrder(a, b) == 0 })
	slices.SortFunc(out.serials, serialOrder)
	slices.SortFunc(out.ids, idOrder)
	slices.SortFunc(out.principals, principalOrder)
	slices.SortFunc(out.lines, lineOrder)
	slices.SortFunc(out.skipped, func(a, b Skipped) int { return cmp.Or(cmp.Compare(a.Record, b.Record), cmp.Compare(a.Index, b.Index)) })
	return out, nil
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
