package bundle

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// The caps on entries in force per server for the roles that have one. The owner has none, because refusing a
// lost-device revocation would be worse than a large KRL.
const (
	capNarrowing = 20_000
	capAgent     = 5_000
	capDelegate  = 5_000
)

// roleCap is the most active entries that role may hold on one server, and 0 for no cap.
func roleCap(role string) int {
	switch role {
	case "narrowing":
		return capNarrowing
	case "agent":
		return capAgent
	case "owner":
		return 0
	}
	return capDelegate
}

// Record is a revocation record that [Admit] accepted: for this tenant and server, signed by the role it names,
// revoking only what the role may, with the signatures its entries need. The host keeps the Records it has admitted and
// gives them to [Revoke].
type Record struct {
	id  string
	rev Revocation
	// signers is how many of the role's keys signed. For an owner record it is the count of admin keys.
	signers int
	items   []item
	// keys are the keys that signed the record, which [Revoke] counts by the document it is given. A record that did not
	// come from [Admit] has none and keeps its signers.
	keys []ssh.PublicKey
	// refused is set by a walk for an owner record that its signatures do not support: it is in the set, and its clears
	// and retires count for nothing.
	refused bool
	// out marks a record that the digest set leaves out, a spent one or one that no key of its role signed. A walk
	// judges it as a target and never as a retire.
	out bool
}

// Refused reports whether an owner record has fewer signatures than an entry of it needs. Such a record is kept, and its
// admin-touching entries are skipped while its routine entries still revoke, but its retires never act.
func (r Record) Refused() bool { return r.refused }

func (r Record) ID() string { return r.id }

func (r Record) Revocation() Revocation { return r.rev }

func (r Record) Signers() int { return r.signers }

// Names reports whether an entry of the record names the agent, by the rule [Admit] holds the "agent" role to. g must be
// the grants document the record was admitted under, so a caller stores the answer at admission and never asks again
// under a later head.
func (r Record) Names(g Grants, agent string) bool {
	s := newScope(g).onlyAgent(agent)
	for _, it := range r.items {
		class, _ := s.classify(it.ca)
		if s.agentMay(it, class) {
			return true
		}
	}
	return false
}

type item struct {
	kind               targetKind
	key, ca            ssh.PublicKey
	serial             uint64
	id                 string
	principal, command string
	notAfter           int64
	// need is how many admin keys had to sign the record for this entry to be admitted, by the grants document of its
	// day. What ends the entry is read from the current document.
	need int
}

func blob(k ssh.PublicKey) string {
	if k == nil {
		return ""
	}
	return string(k.Marshal())
}

func blobOf(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return blob(k)
}

// secretOf names the secret behind a key line, or "" for a line that is not 1 key, so a revocation of a key takes its
// FIDO twin with it. A CA is matched by its blob instead, because sshd trusts a CA by its encoding.
func secretOf(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return sshsig.SecretID(k)
}

func newItems(rev Revocation) ([]item, error) {
	out := make([]item, 0, rev.Add.Len())
	for i, t := range rev.Add.All() {
		it, err := itemOf(t, names.KeyLine)
		if err != nil {
			return nil, fmt.Errorf("add[%d]: %w", i, err)
		}
		it.notAfter, it.need = t.NotAfter, 1
		out = append(out, it)
	}
	return out, nil
}

func itemOf(t Target, parse func(line string) (ssh.PublicKey, error)) (item, error) {
	kind, err := t.shape()
	if err != nil {
		return item{}, err
	}
	it := item{kind: kind, serial: t.Serial, id: t.ID, principal: t.Principal, command: t.Command}
	if kind == tKey {
		it.key, err = parse(t.Key)
	} else {
		it.ca, err = parse(t.CA)
	}
	if err != nil {
		return item{}, err
	}
	return it, nil
}

// Admit holds the record p to what its role may revoke on the server of g and returns the [Record] to keep. It refuses
// with [ErrScope] another tenant or server, signers outside the role, or an entry the role may not revoke; with
// [ErrQuorum] too few of the role's signatures; and with [ErrCap] entries past the role's cap. An owner record that at
// least 1 admin key signed is instead returned with [Record.Refused] set.
func Admit(g Grants, held []Record, p Parsed, now time.Time) (Record, error) {
	c, err := candidate(p)
	if err != nil {
		return Record{}, err
	}
	return admit(g, held, c.rev, c.id, c.keys, now)
}

// prepare returns the record with its signatures counted, before any cap. The cap depends on what else is held, so it
// is [admitBatch]'s.
func prepare(s scope, c cand) (Record, error) {
	g, rev := s.g, c.rev
	if !rev.AppliesTo(g) {
		return Record{}, refuse(ErrScope, "the record is for %s of tenant %s, not for server %s of tenant %s", quote([]byte(rev.Scope)),
			quote([]byte(rev.Tenant)), quote([]byte(g.Server)), quote([]byte(g.Tenant)))
	}
	return holdToRole(s, c)
}

// holdToRole holds rev to what its role may revoke by the document of s, and to the signatures that its entries need. An
// unsigned candidate is read as signed by as many of the role's keys as its entries need, so the quorum is the one rule
// it skips.
func holdToRole(s scope, c cand) (Record, error) {
	rev := c.rev
	keys, err := s.roleKeys(rev.Role)
	if err != nil {
		return Record{}, err
	}
	have := countKeys(keys, c.keys)
	items, err := newItems(rev)
	if err != nil {
		return Record{}, err
	}
	need := 1
	var scoped error
	for i := range items {
		n, err := s.check(rev.Role, items[i])
		switch {
		case err != nil && rev.Role == "owner" && errors.Is(err, ErrScope):
			scoped = cmp.Or(scoped, fmt.Errorf("add[%d]: %w", i, err))
			continue
		case err != nil:
			return Record{}, fmt.Errorf("add[%d]: %w", i, err)
		}
		items[i].need = n
		need = max(need, n)
	}
	if c.unsigned {
		have = need
	}
	// An owner record with too few signatures, or with an entry that the document does not let it revoke, is kept with its
	// verdict and not refused: its retires never act and its admin-touching entries are skipped, but its other entries
	// still revoke.
	short := scoped != nil || have < need
	switch {
	case short && have == 0 && scoped != nil:
		return Record{}, scoped
	case short && (rev.Role != "owner" || have == 0):
		return Record{}, refuse(ErrQuorum, "%d signatures from the role's keys, and the record's entries need %d", have, need)
	}
	return Record{id: c.id, rev: rev, signers: have, items: items, keys: c.keys, refused: short}, nil
}

// keptActive is c as the active record that a host keeps, with no rule of the document applied, for a better copy of an
// active held record that the document no longer admits.
func keptActive(s scope, c cand) (Record, error) {
	items, err := newItems(c.rev)
	if err != nil {
		return Record{}, err
	}
	keys, _ := s.roleKeys(c.rev.Role)
	return Record{id: c.id, rev: c.rev, signers: countKeys(keys, c.keys), items: items, keys: c.keys}, nil
}

func admit(g Grants, held []Record, rev Revocation, id string, signers []ssh.PublicKey, now time.Time) (Record, error) {
	return admitFrom(newScope(g), sliceSource{g, held}, rev, id, signers, now)
}

func admitFrom(s scope, held source, rev Revocation, id string, signers []ssh.PublicKey, now time.Time) (Record, error) {
	out, err := admitBatch(s, held, nil, []cand{{rev: rev, id: id, keys: signers}}, now)
	if err != nil {
		return Record{}, err
	}
	return out[0].Record, out[0].Err
}

// Kept is a record as a store holds it for the stored caps. Signers counts the admin keys that signed an owner record by
// the document in force when it was first kept and never changes, so a [Tally] is never stale for a new document.
type Kept struct {
	ID      string
	Rev     Revocation
	Bytes   int
	Signers int
	// Share is the SHA256 fingerprint ([ssh.FingerprintSHA256]) of the key that alone, among the keys of the record's
	// role in the tenant's policy head when the coordinator stored this copy, signed an agent or delegated record. It is
	// "" when none or 2 or more did, and [Tally.Check] then counts the record in no share.
	Share string
}

func (k Kept) forServer(tenant, server string) bool { return k.Rev.appliesTo(tenant, server) }

// The totals that keep a server's whole store inside what apply can walk in memory: the coordinator refuses a record past
// serverRecords or serverBytes, and the host keeps nothing new past MaxHostRecords or MaxHostBytes. The owner records that
// meet admin_threshold and the agent revocations are in neither, so a flood of other roles can never block either.
const (
	serverRecords  = 200_000
	serverBytes    = 192 << 20
	MaxHostRecords = 250_000
	MaxHostBytes   = 256 << 20
)

func (k Kept) meetsQuorum(adminThreshold int) bool {
	return k.Rev.Role == "owner" && k.Signers >= max(1, adminThreshold)
}

// exemptFromTotal reports whether k is outside a total: an agent revocation, or an owner record that meets adminThreshold,
// or, in the coordinator's total only (cleanups is set), an owner record with no add entry, whose retires only free
// room.
func exemptFromTotal(k Kept, adminThreshold int, cleanups bool) bool {
	return k.Rev.Role == "agent" || k.meetsQuorum(adminThreshold) || cleanups && cleanup(k)
}

func cleanup(k Kept) bool { return k.Rev.Role == "owner" && k.Rev.Add.Len() == 0 }

// pastTotal reports whether the records of held that count, and rec, hold more than records or bytes. A record that is
// [exemptFromTotal] is not counted, and is never refused for the total.
func pastTotal(held iter.Seq2[Kept, error], counted func(Kept) bool, rec Kept, adminThreshold int, cleanups bool, records, bytes int) (bool, error) {
	if exemptFromTotal(rec, adminThreshold, cleanups) {
		return false, nil
	}
	n, size := 1, rec.Bytes
	for k, err := range held {
		if err != nil {
			return false, err
		}
		if counted(k) && !exemptFromTotal(k, adminThreshold, cleanups) {
			n++
			size += k.Bytes
		}
	}
	return overTotal(n, size, records, bytes), nil
}

func overTotal(n, size, records, bytes int) bool { return n > records || size > bytes }

func serverTotalError() error {
	return refuse(ErrCap, "the server's store would pass %d records or %d bytes", serverRecords, serverBytes)
}

func hostTotalError() error {
	return refuse(ErrCap, "the host would keep more than %d records or %d bytes", MaxHostRecords, MaxHostBytes)
}

func storedEntries(rev Revocation) int { return rev.Add.Len() }

// roomCounts is the records, bytes and entries that the room of rec would hold with rec: the records that inRoom accepts,
// and their [storedEntries]. held is read once.
func roomCounts(held iter.Seq2[Kept, error], rec Kept, inRoom func(Kept) bool) (records, size, entries int, err error) {
	records, size, entries = 1, rec.Bytes, storedEntries(rec.Rev)
	for k, err := range held {
		if err != nil {
			return 0, 0, 0, err
		}
		if inRoom(k) {
			records++
			size += k.Bytes
			entries += storedEntries(k.Rev)
		}
	}
	return records, size, entries, nil
}

type roomLimits struct {
	entries, records, bytes int
}

// roomVerdict refuses with [ErrCap] a room of role that holds more than its limits allow.
func roomVerdict(role string, records, size, entries int, limit roomLimits, verb, base string) error {
	role = quote([]byte(role))
	switch {
	case entries > limit.entries:
		return refuse(ErrCap, "%d entries %s for the role %s, over the %d it may %s", entries, verb, role, limit.entries, base)
	case records > limit.records:
		return refuse(ErrCap, "%d records %s for the role %s, over the %d it may %s", records, verb, role, limit.records, base)
	case size > limit.bytes:
		return refuse(ErrCap, "%d bytes of records %s for the role %s, over the %d it may %s", size, verb, role, limit.bytes, base)
	}
	return nil
}

// CheckStored refuses with [ErrCap] a record rec that would take its room past its stored limit on server, or the server's
// records past 200,000 or their bytes past 192 MiB. With times of 2, every room is at most half the host's safety net
// ([CheckSafetyNet]), so a host never refuses what the coordinator accepted. A record whose scope does not take in server
// is refused with [ErrScope].
func CheckStored(held iter.Seq2[Kept, error], rec Kept, server string, adminThreshold, times int, live func(id string) bool) error {
	rev := rec.Rev
	if !rev.appliesTo(rev.Tenant, server) {
		return refuse(ErrScope, "the record is for %s, not for server %s", quote([]byte(rev.Scope)), quote([]byte(server)))
	}
	counted := func(k Kept) bool { return k.forServer(rev.Tenant, server) && (live == nil || live(k.ID)) }
	quorum := rec.meetsQuorum(adminThreshold)
	inRoom := func(k Kept) bool {
		return counted(k) && k.Rev.Role == rev.Role && k.meetsQuorum(adminThreshold) == quorum
	}
	records, size, entries, err := roomCounts(held, rec, inRoom)
	if err != nil {
		return err
	}
	if err := storedRoomVerdict(rev.Role, records, size, entries, times); err != nil {
		return err
	}
	over, err := pastTotal(held, counted, rec, adminThreshold, true, serverRecords, serverBytes)
	if err != nil {
		return err
	}
	if over {
		return serverTotalError()
	}
	return nil
}

// storedRoomVerdict holds a room of the agent or a delegated role to 1 times the role's cap in entries, so that the
// coordinator's raw entries of the role on a server are never fewer than a host's entries in force. [CheckStored] and
// [Tally.Check] both call it, so the room limits have 1 owner.
func storedRoomVerdict(role string, records, size, entries, times int) error {
	return roomVerdict(role, records, size, entries, storedRoomLimits(role, times), "stored", "store")
}

func storedRoomLimits(role string, times int) roomLimits {
	limit := roomLimits{records: times * cmp.Or(roleCap(role), capNarrowing), bytes: times * netBytes / netTimes}
	limit.entries = limit.records
	if SharedRoom(role) {
		limit.entries = roleCap(role)
	}
	return limit
}

// SharedRoom reports whether role is the agent's or a delegation's, whose stored rooms hold 1 times the role's cap in
// entries, a share of half the room for each key, and a retired record until the server's host holds its retire.
func SharedRoom(role string) bool { return role == "agent" || strings.HasPrefix(role, delegatedPrefix) }

// shareVerdict holds the records of role whose only signer in the policy head was key, with the record that would join
// them, to half of the stored room in entries and in bytes, so that 1 stolen key always leaves the other half of the
// room to the role's other keys.
func shareVerdict(role, key string, size, entries, times int) error {
	room := storedRoomLimits(role, times)
	limit := roomLimits{entries: room.entries / 2, records: math.MaxInt, bytes: room.bytes / 2}
	return roomVerdict(role, 0, size, entries, limit, "stored for the share of the key "+quote([]byte(key)), "store")
}

// The host's safety net against a hostile coordinator or a stolen key: per role, the host keeps at most this many times
// the role's cap in entries, as many records, and netBytes of record bytes.
const (
	netTimes = 4
	netBytes = 64 << 20
)

// MaxRevoked is the most things of a render's revoked set ([Revoked.Things]), and [RevokeAround] refuses a render whose set would
// hold more ([ErrRevokedFull]). It is the most entries that the host's rooms keep, and the twin of each key entry, plus a
// sixteenth, so that no set that a render makes from records the host kept is refused.
const MaxRevoked = maxSetThings + maxSetThings/16

const (
	minEntryBytes = len(`{"key":"ssh-ed25519 `) + 68 + len(`"},`)
	// maxSetThings is every entry of the rooms, and a twin for each key entry, which [revoke] lists beside its key.
	maxSetThings = MaxHostBytes/minEntryBytes + netTimes*capNarrowing + netTimes*capAgent + 2*netTimes*capNarrowing + netTimes*capAgent
)

func safetyNetRoomVerdict(role string, records, size, entries int) error {
	n := netTimes * cmp.Or(roleCap(role), capNarrowing)
	return roomVerdict(role, records, size, entries, roomLimits{entries: n, records: n, bytes: netBytes}, "kept", "keep")
}

// CheckSafetyNet refuses with [ErrCap] a record rec whose room on server would hold more than 4 times its cap in entries or
// in records or more than 64 MiB, or that would take the host past 250,000 records or 256 MiB. It never evicts, so what the
// host keeps does not depend on arrival order. A record whose scope does not take in server is refused with [ErrScope].
func CheckSafetyNet(held iter.Seq2[Kept, error], rec Kept, server string, adminThreshold int) error {
	if !rec.Rev.appliesTo(rec.Rev.Tenant, server) {
		return refuse(ErrScope, "the record is for %s, not for server %s", quote([]byte(rec.Rev.Scope)), quote([]byte(server)))
	}
	quorum := rec.meetsQuorum(adminThreshold)
	inRoom := func(k Kept) bool {
		return k.Rev.Role == rec.Rev.Role && k.forServer(rec.Rev.Tenant, server) && k.meetsQuorum(adminThreshold) == quorum
	}
	records, size, entries, err := roomCounts(held, rec, inRoom)
	if err != nil {
		return err
	}
	if err := safetyNetRoomVerdict(rec.Rev.Role, records, size, entries); err != nil {
		return err
	}
	over, err := pastTotal(held, func(k Kept) bool { return k.forServer(rec.Rev.Tenant, server) }, rec, adminThreshold, false, MaxHostRecords, MaxHostBytes)
	if err != nil {
		return err
	}
	if over {
		return hostTotalError()
	}
	return nil
}

// AppliesTo reports whether the record is for the tenant and server of g. It names the tenant, so a record cannot be
// replayed into another, and a host keeps no record for which it is false.
func (r Revocation) AppliesTo(g Grants) bool { return r.appliesTo(g.Tenant, g.Server) }

func (r Revocation) appliesTo(tenant, server string) bool {
	one, all, ok := r.reach(tenant)
	return ok && (all || one == server)
}

// reach is the 1 rule of which servers of tenant a record reaches: every one when all is set, and otherwise the 1
// called server. ok is false for a record of another tenant, and for a scope that reaches no server.
func (r Revocation) reach(tenant string) (server string, all, ok bool) {
	switch {
	case r.Tenant != tenant:
		return "", false, false
	case r.Scope == scopeTenant:
		return "", true, true
	}
	server, ok = strings.CutPrefix(r.Scope, scopeServerPrefix)
	return server, false, ok
}

type scope struct {
	g                                                              Grants
	routine                                                        string
	admins, readKeys                                               map[string]bool
	delegates                                                      map[string]string
	agentNames                                                     map[string]bool
	adminPrincipals                                                map[string]bool
	adminSecrets, recoverySecrets, breakGlassSecrets, agentSecrets map[string]bool
}

func newScope(g Grants) scope {
	s := scope{
		g: g, routine: blobOf(g.RoutineCA), admins: map[string]bool{}, readKeys: map[string]bool{},
		delegates: map[string]string{}, agentNames: map[string]bool{}, adminPrincipals: map[string]bool{},
		adminSecrets: map[string]bool{}, recoverySecrets: map[string]bool{}, breakGlassSecrets: map[string]bool{},
		agentSecrets: map[string]bool{},
	}
	for _, line := range g.AdminKeys.All() {
		s.admins[blobOf(line)] = true
		s.adminSecrets[secretOf(line)] = true
	}
	for _, line := range g.RecoveryKeys.All() {
		s.recoverySecrets[secretOf(line)] = true
	}
	for _, line := range g.BreakGlass.All() {
		s.breakGlassSecrets[secretOf(line)] = true
	}
	for _, line := range g.ReadKeys.All() {
		s.readKeys[blobOf(line)] = true
	}
	for a := range g.Agents.All() {
		s.agentNames[a.Name] = true
		for _, line := range a.Value.Keys.All() {
			s.agentSecrets[secretOf(line)] = true
		}
	}
	for d := range g.Delegations.All() {
		// A delegation is a CA only with the cert kind.
		if !d.Value.Scope.hasKind("cert") {
			continue
		}
		for _, line := range d.Value.Keys.All() {
			s.delegates[blobOf(line)] = d.Name
		}
	}
	for a := range g.Accounts.All() {
		for _, p := range a.Value.AdminPrincipals.All() {
			s.adminPrincipals[p] = true
		}
	}
	return s
}

// onlyAgent returns s narrowed to the agent called name, so that [scope.agentMay] answers for that agent alone. An
// agent that the document does not hold leaves no agent.
func (s scope) onlyAgent(name string) scope {
	s.agentNames, s.agentSecrets = map[string]bool{}, map[string]bool{}
	a, ok := s.g.Agents.Get(name)
	if !ok {
		return s
	}
	s.agentNames[name] = true
	for _, line := range a.Keys.All() {
		s.agentSecrets[secretOf(line)] = true
	}
	return s
}

// roleKeys is the set of blobs of the keys that may sign a record of role. A delegation that is not in the document, or
// that does not sign certificates, has no right to revoke any.
func (s scope) roleKeys(role string) (map[string]bool, error) {
	switch role {
	case "owner":
		return s.admins, nil
	case "narrowing":
		if b := blobOf(s.g.NarrowingKey); b != "" {
			return map[string]bool{b: true}, nil
		}
		return nil, refuse(ErrScope, "the grants document has no narrowing key")
	case "agent":
		return s.readKeys, nil
	}
	id, _ := strings.CutPrefix(role, delegatedPrefix)
	d, ok := s.g.Delegations.Get(id)
	if !ok {
		return nil, refuse(ErrScope, "the grants document has no delegation %s", quote([]byte(id)))
	}
	if !d.Scope.hasKind("cert") {
		return nil, refuse(ErrScope, "delegation %s does not sign certificates, so it has none to revoke", quote([]byte(id)))
	}
	keys := map[string]bool{}
	for _, line := range d.Keys.All() {
		keys[blobOf(line)] = true
	}
	return keys, nil
}

// NamespaceKeys returns the keys that may sign in namespace, for a caller that checks a message's signatures before it
// parses the message. It does not read a delegation's expiry or hosts, which [CheckNext] holds, so it can give a key of a
// delegation that has lapsed.
func NamespaceKeys(g Grants, namespace string) (keys []ssh.PublicKey, ok bool) {
	kind, _ := kindOf(namespace)
	blobs := map[string]bool{}
	var roles []string
	switch kind {
	case KindGrants:
		for _, k := range keysOf(g.AdminKeys) {
			blobs[blob(k)] = true
		}
	case KindGrantsDelegated:
		for d := range g.Delegations.All() {
			if !d.Value.signsDocuments() {
				continue
			}
			for _, line := range d.Value.Keys.All() {
				blobs[blobOf(line)] = true
			}
		}
	case KindSync:
		for _, line := range g.SyncKeys.All() {
			blobs[blobOf(line)] = true
		}
	case KindRevokeOwner, KindRevokeNarrowing, KindRevokeAgent:
		roles = []string{roleOf(kind)}
	case KindRevokeDelegated:
		for d := range g.Delegations.All() {
			roles = append(roles, delegatedPrefix+d.Name)
		}
	default:
		return nil, false
	}
	s := newScope(g)
	for _, r := range roles {
		set, err := s.roleKeys(r)
		if err != nil {
			continue // no narrowing key, or a delegation that signs no certificates: no key may sign for it
		}
		for b := range set {
			blobs[b] = true
		}
	}
	return keysOfBlobs(blobs), true
}

// keysOfBlobs returns the keys of a set of blobs, in ascending order of blob. A blob that does not parse is left out,
// since admission never counts it either.
func keysOfBlobs(blobs map[string]bool) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, b := range slices.Sorted(maps.Keys(blobs)) {
		if k, err := ssh.ParsePublicKey([]byte(b)); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

type caClass uint8

const (
	caUnknown caClass = iota
	caRoutine
	caAdmin
	caDelegate
)

func (s scope) classify(k ssh.PublicKey) (caClass, string) { return s.classifyBlob(blob(k)) }

func (s scope) classifyBlob(b string) (caClass, string) {
	switch id, delegate := s.delegates[b]; {
	case b == "":
		return caUnknown, ""
	case b == s.routine:
		return caRoutine, ""
	case s.admins[b]:
		return caAdmin, ""
	case delegate:
		return caDelegate, id
	}
	return caUnknown, ""
}

func (s scope) touchesAdmin(it item) bool {
	if class, _ := s.classify(it.ca); class == caAdmin {
		return true
	}
	local, _ := names.SplitPrincipal(it.principal)
	return s.adminPrincipals[it.principal] || local != "" && (local == s.g.RootAccount || local == s.g.BreakGlassAccount)
}

// nowAdmin says why an entry of r, admitted under an earlier document, would now revoke admin access that its role has no
// quorum to revoke, or "" if it would not. An admin or break-glass key is never revoked by a record, whoever signed it, since
// only a grants document under quorum removes it.
func (s scope) nowAdmin(r *Record, it item) string { return s.skip(it, s.exempt(r, it)) }

// skip is the 1 rule of the skips: why the document of s keeps it from taking effect, or "" when it does not, for an entry
// or a thing of a revoked set. A key that is a recovery key now is skipped whatever else holds, a marked thing of a set
// included.
func (s scope) skip(it item, exempt bool) string {
	if it.kind == tKey && s.recoverySecrets[sshsig.SecretID(it.key)] {
		return "a key that is now a recovery key"
	}
	if exempt {
		return ""
	}
	switch {
	case it.kind == tKey && s.privileged(it.key):
		return "a key that is now an admin key or a break-glass key"
	case it.kind != tKey && s.touchesAdmin(it):
		return "a certificate under a CA that is now an admin key, or for an admin principal or the root or break-glass account"
	}
	return ""
}

// exempt is whether r meets what the skips ask of its entry it. An entry that is no key meets it when r is an owner record
// with as many signatures as admin_threshold, and no key entry meets it, so only a grants document under quorum removes an
// admin or break-glass key.
func (s scope) exempt(r *Record, it item) bool {
	return it.kind != tKey && r.rev.Role == "owner" && r.signers >= s.threshold()
}

func (s scope) marks(r *Record, it item) bool { return !r.refused && s.exempt(r, it) }

// privileged reports whether k is an admin key or a break-glass key of the document of s, which no revocation takes
// away whoever signed it.
func (s scope) privileged(k ssh.PublicKey) bool {
	secret := sshsig.SecretID(k)
	return s.adminSecrets[secret] || s.breakGlassSecrets[secret]
}

// agentMay is the rule for the entries that a read key may revoke: the key of any agent, or an ID that is the name of an
// agent, under the routine CA or a delegation's CA. An agent's name can equal the ID of an admin certificate, so the CA
// decides and a read key never reaches an admin CA.
func (s scope) agentMay(it item, class caClass) bool {
	return it.kind == tKey && s.agentSecrets[sshsig.SecretID(it.key)] ||
		s.agentNames[it.id] && (class == caRoutine || class == caDelegate)
}

// check holds one entry to what role may revoke, and returns how many admin keys the entry needs. A Scope or Quorum
// refusal's basis reads the same inputs ([footprint], [Bases.caMay]), so a change to what a role's rule reads here
// changes those 2 with it, or readmission skips a record that the new rule would admit.
func (s scope) check(role string, it item) (int, error) {
	class, delegate := s.classify(it.ca)
	switch role {
	case "owner":
		if it.kind == tKey {
			if s.privileged(it.key) {
				return 0, refuse(ErrScope, "an admin or break-glass key, which only a grants document under quorum removes")
			}
			return 1, nil
		}
		if class == caUnknown {
			return 0, refuse(ErrScope, "a CA that the grants document does not hold")
		}
		// A bounded line names the routine CA or a delegation, never an admin key, so the entry would revoke nothing.
		if it.kind == tLine && class == caAdmin {
			return 0, refuse(ErrScope, "a line of an admin CA, which has no bounded line")
		}
		if s.touchesAdmin(it) {
			return int(s.g.AdminThreshold), nil //nolint:gosec // the threshold is at most 15
		}
		return 1, nil
	case "narrowing":
		switch {
		case class != caRoutine:
			return 0, refuse(ErrScope, "the narrowing key revokes certificates and lines of the routine CA only")
		case it.kind == tSerial && it.notAfter == 0:
			return 0, refuse(ErrScope, "a narrowing serial entry carries its certificate's expiry")
		}
		return 1, nil
	case "agent":
		if !s.agentMay(it, class) {
			return 0, refuse(ErrScope, "a read key revokes an agent's own key and the certificate IDs of that agent only")
		}
		return 1, nil
	}
	id, _ := strings.CutPrefix(role, delegatedPrefix)
	if (it.kind != tSerial && it.kind != tID) || delegate != id {
		return 0, refuse(ErrScope, "a delegate revokes serials and IDs under its own CA only")
	}
	return 1, nil
}
