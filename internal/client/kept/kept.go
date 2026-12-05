// Package kept is the owner device's kept set of 1 tenant: every record that a list pass showed this device or that it posted,
// so that a coordinator that withholds from a host a record the owner has seen shows in `tilism status`. Nothing here verifies
// a signature: Keys holds the keys whose signatures the caller verified.
package kept

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// MaxServers is the most servers of a head, the bound of a policy document's hosts.
const MaxServers = 4096

const widestHostName = 64

// maxFile is the most bytes of the file that [Load] reads and [Save] writes, derived from every other bound so that a set
// within its rooms always fits it.
var maxFile = fileBound()

// fileBound is [maxFile], the file at its widest JSON: every pool's rooms and stub rooms, each host and over-mark scope for a
// head of [MaxServers] servers and the tenant, every over mark's keys, and the frame. A key line's printable ASCII takes at most
// 6 bytes a character in JSON (`<` is `\u003c`).
func fileBound() int {
	total := 0
	for pool := range pools {
		total += pools[pool].bytes + stubRoom(pool).bytes
	}
	host := strings.Repeat("a", widestHostName)
	key := strings.Repeat("<", names.MaxKeyLine)
	widest := Host{Key: key, Mark: math.MaxUint64, Behind: math.MinInt64, Judged: math.MaxUint64}
	perServer := jsonSize(map[string]Host{host: widest}) - len("{}") + len(",")
	perServer += len(pools) * (jsonSize(names.ScopeServerPrefix+host) + len(","))
	overKeys := len(pools) * maxOverKeys * (jsonSize(key) + len(","))
	frame := file{V: 2, Records: []Record{}, Hosts: map[string]Host{}, Passes: math.MaxUint64, Over: map[Pool]Over{}}
	for pool := range pools {
		frame.Over[pool] = Over{Scopes: []string{""}, Keys: []string{""}, Truncated: true}
	}
	return total + (MaxServers+1)*perServer + overKeys + jsonSize(frame) + len("\n")
}

func jsonSize(v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("kept: a bound of the file does not encode: %v", err))
	}
	return len(raw)
}

// Pool is 1 of the kept set's pools. Its value is the role's word in the finding of a listing past its room, which the
// posted pool never gives.
type Pool string

const (
	PoolOwner     Pool = "owner"
	PoolPosted    Pool = "posted"
	PoolNarrowing Pool = "narrowing"
	PoolAgent     Pool = "agent"
	PoolDelegated Pool = "delegated"
)

type bound struct{ records, bytes int }

// The coordinator's bound on a tenant's live narrowing records and their bytes. An honest coordinator never lists past it, so
// the narrowing pool holds twice its records.
const (
	TenantNarrowingRecords = 2_400
	TenantNarrowingBytes   = 3 << 20
)

// pools is the 1 owner of each pool's bound, its whole records and its bytes of kept state, which hold the file to
// [maxFile] for a head of up to 256 servers. Its stub room holds as many records in a quarter of its bytes ([stubRoom]).
var pools = map[Pool]bound{
	PoolOwner:     {records: 4_800, bytes: 6 << 20},
	PoolPosted:    {records: 4_800, bytes: 6 << 20},
	PoolNarrowing: {records: 2 * TenantNarrowingRecords, bytes: 8 << 20},
	PoolAgent:     {records: 1_200, bytes: 2 << 20},
	PoolDelegated: {records: 1_200, bytes: 2 << 20},
}

var poolOfNamespace = map[string]Pool{
	bundle.NamespaceRevokeOwner:     PoolOwner,
	bundle.NamespaceRevokeNarrowing: PoolNarrowing,
	bundle.NamespaceRevokeAgent:     PoolAgent,
	bundle.NamespaceRevokeDelegated: PoolDelegated,
}

// maxOverKeys is the most keys that the over mark of 1 pool holds. Past it a key is not added and the mark is truncated
// ([Over.Truncated]).
const maxOverKeys = 64

func stubRoom(pool Pool) bound {
	b := pools[pool]
	return bound{records: b.records, bytes: b.bytes / 4}
}

// maxRecords is the most records of every room together, which [Load] holds a file to before it reads one record.
func maxRecords() int {
	n := 0
	for _, b := range pools {
		n += 2 * b.records
	}
	return n
}

// ErrUnreadable is a kept set that can't be read or is past its bounds, which no check judges a host by.
var ErrUnreadable = errors.New("the records that this device has seen can't be read")

// Record is 1 kept record, whole with Object, or a stub with Spends instead, the latest `not_after` of its entries in Unix seconds, or 0 when no mark spends it. Full is
// a stub that is no evidence: one that its pool had no room for whole, or one that only the kept set took past a room.
type Record struct {
	ID        string   `json:"id"`
	Scope     string   `json:"scope"`
	Posted    bool     `json:"posted,omitempty"`
	Namespace string   `json:"namespace"`
	Keys      []string `json:"keys,omitempty"`
	Object    []byte   `json:"object,omitempty"`
	Spends    int64    `json:"spends,omitempty"`
	Full      bool     `json:"full,omitempty"`
	Lacked    uint64   `json:"lacked,omitempty"`
}

func (r Record) Whole() bool { return r.Object != nil }

func (r Record) For(host string) bool { return ScopeHolds(r.Scope, host) }

// ScopeHolds reports whether a record of scope is for host, which is the 1 reading of a record's scope here.
func ScopeHolds(scope, host string) bool {
	return scope == names.ScopeTenant || scope == names.ScopeServerPrefix+host
}

// PoolOf is the pool that r counts in: [PoolPosted] for a record that this device posted, and the pool of its namespace for
// any other.
func PoolOf(r Record) Pool {
	if r.Posted {
		return PoolPosted
	}
	return ListedPool(r.Namespace)
}

func ListedPool(namespace string) Pool { return poolOfNamespace[namespace] }

type room struct {
	pool Pool
	stub bool
}

func roomOf(r Record) room { return room{pool: PoolOf(r), stub: !r.Whole()} }

func (rm room) bound() bound {
	if rm.stub {
		return stubRoom(rm.pool)
	}
	return pools[rm.pool]
}

// Host is what the check carries of 1 host between runs. Key is the report key in wire form whose reports gave Mark, the
// `time_mark` of the latest such report that verified, which spends kept records.
type Host struct {
	Key    string `json:"key,omitempty"`
	Mark   uint64 `json:"mark,omitempty"`
	Behind int64  `json:"behind,omitempty"`
	Judged uint64 `json:"judged,omitempty"`
}

// Over is the over mark of 1 pool: the scopes of records past its stub room that were not kept, and the key lines that signed
// such records, which a head that lists none of them clears. A Truncated mark lacks keys past [maxOverKeys], so only a head
// that lists no key of its role clears it ([Set.Retain]).
type Over struct {
	Scopes    []string `json:"scopes"`
	Keys      []string `json:"keys,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

type Set struct {
	records map[string]Record
	hosts   map[string]Host
	passes  uint64
	filled  map[room]bound
	over    map[Pool]Over
}

func newSet() *Set {
	return &Set{records: map[string]Record{}, hosts: map[string]Host{}, filled: map[room]bound{}, over: map[Pool]Over{}}
}

type file struct {
	V       int             `json:"v"`
	Records []Record        `json:"records"`
	Hosts   map[string]Host `json:"hosts"`
	Passes  uint64          `json:"passes,omitempty"`
	Over    map[Pool]Over   `json:"over,omitempty"`
}

// Load reads the kept set from the owner state directory owner. A file that is not there is an empty set. Any other failure,
// a file past [maxFile] or a room's bound included, wraps [ErrUnreadable].
func Load(owner string) (*Set, error) {
	raw, err := localstate.ReadFile(filepath.Join(owner, localstate.KeptFile), int64(maxFile))
	if errors.Is(err, fs.ErrNotExist) {
		return newSet(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	var f file
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	if err := f.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	s := newSet()
	s.passes = f.Passes
	for _, r := range f.Records {
		s.put(r)
	}
	if err := s.checkRooms(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	maps.Copy(s.hosts, f.Hosts)
	maps.Copy(s.over, f.Over)
	return s, nil
}

// checkRooms is the 1 owner of whether each room of s is within its bound, which [Load] and [Save] both hold a set to, so that
// no file is written that Load refuses.
func (s *Set) checkRooms() error {
	for rm, at := range s.filled {
		if b := rm.bound(); at.records > b.records || at.bytes > b.bytes {
			return fmt.Errorf("the %s pool holds more than its room", rm.pool)
		}
	}
	return nil
}

// check is the 1 owner of the file's grammar, which [Load] holds a file to and [Save] holds what it writes to: version 2, with at most [maxRecords] records in ascending ID order.
func (f file) check() error {
	switch {
	case f.V != 2:
		return fmt.Errorf("its version is %d, and this Tilism Access reads 2", f.V)
	case len(f.Records) > maxRecords():
		return fmt.Errorf("it holds %d records, over the %d that it may", len(f.Records), maxRecords())
	}
	last := ""
	for i, r := range f.Records {
		if err := r.check(); err != nil {
			return fmt.Errorf("record %d: %w", i, err)
		}
		if r.ID <= last {
			return fmt.Errorf("record %d is not above the one before it", i)
		}
		last = r.ID
	}
	for name, h := range f.Hosts {
		if !names.ValidLowerHost(name) {
			return errors.New("it names a host that is no host name")
		}
		if _, err := names.KeyLine(h.Key); h.Key != "" && err != nil {
			return fmt.Errorf("the report key of host %s: %w", name, err)
		}
	}
	for pool, o := range f.Over {
		if err := o.check(pool); err != nil {
			return fmt.Errorf("the over mark of the %s pool: %w", pool, err)
		}
	}
	return nil
}

func (r Record) check() error {
	switch {
	case !names.ValidPreviousHash(r.ID):
		return errors.New("its ID is not sha256: and 64 hex digits")
	case !names.ValidScope(r.Scope):
		return errors.New("its scope names neither the tenant nor a server")
	case !slices.Contains(bundle.RecordNamespaces(), r.Namespace):
		return errors.New("its namespace is not a record's")
	case len(r.Keys) > sshsig.MaxSignatures:
		return fmt.Errorf("it names more verified keys than the %d signatures of a record", sshsig.MaxSignatures)
	case r.Spends < 0:
		return errors.New("its spend is before 1970")
	case r.Full && r.Whole():
		return errors.New("a whole record is marked as a stub of a full pool")
	case !r.Whole():
	case bundle.RecordID(r.Object) != r.ID:
		return errors.New("its bytes are not those of its ID")
	case r.Spends != 0:
		return errors.New("a whole record holds a spend of its own")
	case len(r.Object) > commonv1.MaxRecordObject:
		return fmt.Errorf("its bytes are over the %d of a record", commonv1.MaxRecordObject)
	}
	return keyLines(r.Keys)
}

func (o Over) check(pool Pool) error {
	switch {
	case pools[pool] == (bound{}):
		return errors.New("it is the mark of no pool")
	case len(o.Scopes) == 0:
		return errors.New("it holds no scope")
	case len(o.Keys) > maxOverKeys:
		return fmt.Errorf("it holds more than %d keys", maxOverKeys)
	}
	last := ""
	for _, scope := range o.Scopes {
		if !names.ValidScope(scope) || scope <= last {
			return errors.New("a scope names neither the tenant nor a server, or the scopes do not ascend")
		}
		last = scope
	}
	return keyLines(o.Keys)
}

func keyLines(lines []string) error {
	for _, line := range lines {
		if _, err := names.KeyLine(line); err != nil {
			return err
		}
	}
	return nil
}

// Save writes s in place of the file, under the owner lock that the caller holds. A set past [maxFile], with a room past its
// bound ([Set.checkRooms]) or outside the file's grammar ([file.check]) is an error and writes nothing, because a file that
// [Load] refuses would leave every check unable to run. These are the checks that Load runs, so that 1 rule decides what
// loads.
func Save(owner string, s *Set) error {
	if err := s.checkRooms(); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	f := file{V: 2, Records: s.All(), Hosts: s.hosts, Passes: s.passes, Over: s.over}
	if err := f.check(); err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	if len(raw)+1 > maxFile {
		return fmt.Errorf("kept: %d bytes are over the %d that the file holds", len(raw)+1, maxFile)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.KeptFile), append(raw, '\n'))
}

// Posted keeps each of entries, records of tenant that this device posted and the service took with STORED or DUPLICATE,
// marked as posted, under the owner lock that the caller holds, whatever the head's servers are, because a host enrolled later
// is judged by them. A record of another tenant or whose bytes do not read in its first signature's namespace is not kept, and
// a set that can't be read or saved is the error.
func Posted(owner, tenant string, entries []*commonv1.Entry) error {
	s, err := Load(owner)
	if err != nil {
		return err
	}
	if !s.TakePosted(tenant, entries) {
		return nil
	}
	return Save(owner, s)
}

// TakePosted is the keep of [Posted] in s alone, for a caller that saves s itself, and reports whether it changed s.
func (s *Set) TakePosted(tenant string, entries []*commonv1.Entry) bool {
	changed := false
	for _, e := range entries {
		r, signers, ok := postedRecord(tenant, e)
		if !ok {
			continue
		}
		if prev, had := s.records[r.ID]; had {
			if prev.Posted && prev.Whole() {
				continue
			}
			r.Keys, r.Lacked = prev.Keys, prev.Lacked
		}
		s.keep(r, signers)
		changed = true
	}
	return changed
}

// postedRecord is e as a posted [Record] of tenant, with the key lines that its signatures name, and false for one that
// [Posted] does not keep.
func postedRecord(tenant string, e *commonv1.Entry) (Record, []string, bool) {
	if len(e.GetSigs()) == 0 {
		return Record{}, nil, false
	}
	ns, err := sshsig.Namespace(e.GetSigs()[0])
	if err != nil {
		return Record{}, nil, false
	}
	obj := e.GetObject()
	id := bundle.RecordID(obj)
	k, err := bundle.KeptOf(bundle.Stored{ID: id, Namespace: ns, Load: func() ([]byte, error) { return obj, nil }})
	if err != nil || k.Rev.Tenant != tenant {
		return Record{}, nil, false
	}
	r := Record{ID: id, Scope: k.Rev.Scope, Posted: true, Namespace: ns, Object: obj}
	return r, signerLines(e.GetSigs()), r.check() == nil
}

// signerLines is the key line of each key that sigs name and that [Load] reads. A signature that names none adds no line, so
// that an over mark that it alone signed for clears by its scopes only, which fails closed.
func signerLines(sigs [][]byte) []string {
	var out []string
	for _, sig := range sigs {
		key, err := sshsig.Signer(sig)
		if err != nil {
			continue
		}
		if line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))); keyLines([]string{line}) == nil && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out
}

// Post is a record that this device is about to sign and post, as its room in [PoolPosted] counts it.
type Post struct {
	Scope string
	Size  int
}

// PostedRoom reports whether the own-posts pool of owner's kept set has no room for posts whole, and whether its stub room
// has none either, past which a post is not kept at all. A set that can't be read has no room in either, so that the owner
// is told.
func PostedRoom(owner string, posts []Post) (poolFull, stubsFull bool) {
	s, err := Load(owner)
	if err != nil {
		return true, true
	}
	var whole, stubs bound
	for _, p := range posts {
		post := Record{ID: "sha256:" + strings.Repeat("f", 64), Scope: p.Scope, Posted: true, Namespace: bundle.NamespaceRevokeOwner, Object: make([]byte, p.Size)}
		stub := post.stub()
		stub.Full = true
		whole = bound{records: whole.records + 1, bytes: whole.bytes + encodedSize(post)}
		stubs = bound{records: stubs.records + 1, bytes: stubs.bytes + encodedSize(stub)}
	}
	over := func(rm room, add bound) bool {
		at, b := s.filled[rm], rm.bound()
		return at.records+add.records > b.records || at.bytes+add.bytes > b.bytes
	}
	return over(room{pool: PoolPosted}, whole), over(room{pool: PoolPosted, stub: true}, stubs)
}

func (s *Set) Get(id string) (Record, bool) {
	r, ok := s.records[id]
	return r, ok
}

// Put keeps r in place of any record with its ID, and reports whether it kept r as it is. A record that would take its room
// past its bound ([Set.fits]) is not added as it is, and a Put that grows neither its room's records nor its bytes always
// fits.
func (s *Set) Put(r Record, hosts []string) bool {
	if !r.Posted && !forAny(r.Scope, hosts) {
		return false
	}
	return s.keep(r, r.Keys)
}

// keep is [Set.Put] for a record that its hosts' rule let in. signers is the keys that the over mark takes when r does not
// fit its stub room.
func (s *Set) keep(r Record, signers []string) bool {
	if s.fits(r) {
		s.put(r)
		return true
	}
	prev, had := s.records[r.ID]
	if had && prev.Whole() && r.Whole() {
		return false
	}
	if r.Whole() {
		// A stub that is rewritten keeps whether it is evidence, so that a listing again past the pool can't turn a finding into
		// information. Full is set before the fit so that the size checked is the size kept.
		stub := r.stub()
		stub.Full = !had || prev.Full
		if s.fits(stub) {
			s.put(stub)
			return false
		}
	}
	s.markOver(PoolOf(r), r.Scope, signers)
	return false
}

func (s *Set) fits(r Record) bool {
	rm := roomOf(r)
	at, b := s.filled[rm], rm.bound()
	count, after := at.records+1, at.bytes+encodedSize(r)
	if prev, had := s.records[r.ID]; had && roomOf(prev) == rm {
		count, after = count-1, after-encodedSize(prev)
	}
	return count <= max(at.records, b.records) && after <= max(at.bytes, b.bytes)
}

func (s *Set) markOver(pool Pool, scope string, keys []string) {
	o := s.over[pool]
	o.Scopes, o.Keys = slices.Clone(o.Scopes), slices.Clone(o.Keys)
	if !slices.Contains(o.Scopes, scope) {
		o.Scopes = append(o.Scopes, scope)
		slices.Sort(o.Scopes)
	}
	for _, k := range keys {
		switch {
		case slices.Contains(o.Keys, k):
		case len(o.Keys) < maxOverKeys:
			o.Keys = append(o.Keys, k)
		default:
			o.Truncated = true
		}
	}
	s.over[pool] = o
}

func (s *Set) put(r Record) {
	s.Drop(r.ID)
	s.records[r.ID] = r
	s.count(r, 1)
}

func (s *Set) count(r Record, sign int) {
	rm := roomOf(r)
	at := s.filled[rm]
	s.filled[rm] = bound{records: at.records + sign, bytes: at.bytes + sign*encodedSize(r)}
}

// stub is r, a whole record, as its stub. A mark never spends a record whose bytes do not read, so that such a record stays.
func (r Record) stub() Record {
	stub := Record{ID: r.ID, Scope: r.Scope, Posted: r.Posted, Namespace: r.Namespace, Keys: r.Keys, Lacked: r.Lacked}
	obj := r.Object
	if k, err := bundle.KeptOf(bundle.Stored{ID: r.ID, Namespace: r.Namespace, Load: func() ([]byte, error) { return obj, nil }}); err == nil {
		stub.Spends = SpendsOf(k.Rev)
	}
	return stub
}

// Stub keeps the record with ID id, a whole one that this device did not post, as its stub, and reports whether it did. A stub
// that does not fit its stub room leaves the record as it is and sets its pool's over mark.
func (s *Set) Stub(id string, evidence bool) bool {
	r, ok := s.records[id]
	if !ok || !r.Whole() || r.Posted {
		return false
	}
	stub := r.stub()
	stub.Full = !evidence
	if !s.fits(stub) {
		s.markOver(PoolOf(stub), stub.Scope, stub.Keys)
		return false
	}
	s.put(stub)
	return true
}

// never is a mark past any record's spend, at which [bundle.Spent] is false only for a record that no mark spends.
var never = time.Unix(1<<40, 0)

// SpendsOf is [Record.Spends] for rev: the latest `not_after` of its entries, or 0 for a record that no mark spends.
func SpendsOf(rev bundle.Revocation) int64 {
	if !bundle.Spent(rev, never) {
		return 0
	}
	var latest int64
	for _, t := range rev.Add.All() {
		latest = max(latest, t.NotAfter)
	}
	return latest
}

// Filled is a pool whose stubs or over mark leave a host unable to be checked. Over is that an over mark stands, which no mark
// clears, and otherwise only stubs stand, which a mark of every host of their scope spends.
type Filled struct {
	Pool Pool
	Over bool
}

// PastRoom is what s's stubs of host's scopes and the over marks that name 1 of them say of host. evidence is the pools, in
// ascending order, where a listing took a kept record past the room of every host of its scope, a finding against the
// coordinator, and filled is each pool whose stubs or over mark are no evidence.
func (s *Set) PastRoom(host string) (evidence []Pool, filled []Filled) {
	past, over := map[Pool]bool{}, map[Pool]bool{}
	for pool, o := range s.over {
		if slices.ContainsFunc(o.Scopes, func(scope string) bool { return ScopeHolds(scope, host) }) {
			over[pool] = true
		}
	}
	full := maps.Clone(over)
	for _, r := range s.records {
		if r.Whole() || !r.For(host) {
			continue
		}
		if r.Full {
			full[PoolOf(r)] = true
		} else {
			past[PoolOf(r)] = true
		}
	}
	for _, pool := range slices.Sorted(maps.Keys(full)) {
		filled = append(filled, Filled{Pool: pool, Over: over[pool]})
	}
	return slices.Sorted(maps.Keys(past)), filled
}

// encodedSize is the bytes that r takes in the file, with the comma before it, at the widest Lacked that [Set.NoteLacked] can
// give it, so that a note never takes a room past its bound.
func encodedSize(r Record) int {
	r.Lacked = math.MaxUint64
	raw, err := json.Marshal(r)
	if err != nil {
		return maxFile + 1
	}
	return len(raw) + 1
}

func (s *Set) Drop(id string) {
	if r, ok := s.records[id]; ok {
		s.count(r, -1)
		delete(s.records, id)
	}
}

// HeadKeys is what [Set.Retain] asks of the keys of the owner's verified head.
type HeadKeys interface {
	// Signs reports whether the head lists line among the keys of the role of namespace.
	Signs(namespace, line string) bool
	// HasRole reports whether the head lists any key of the role of namespace.
	HasRole(namespace string) bool
}

// Retain holds s to the owner's verified head and reports whether that changed s. It drops what is for none of servers, scope
// `tenant` aside, and keeps only the keys that the head lists, so that each rotation's signatures can't pass the
// [sshsig.MaxSignatures] keys that [Save] writes.
func (s *Set) Retain(servers []string, head HeadKeys) bool {
	changed := false
	inHead := func(scope string) bool { return scope == names.ScopeTenant || forAny(scope, servers) }
	inHeadKeys := func(namespaces []string, keys []string) []string {
		return slices.DeleteFunc(slices.Clone(keys), func(line string) bool {
			return !slices.ContainsFunc(namespaces, func(ns string) bool { return head.Signs(ns, line) })
		})
	}
	for id, r := range s.records {
		switch held := inHeadKeys([]string{r.Namespace}, r.Keys); {
		case !inHead(r.Scope) || (len(r.Keys) > 0 && len(held) == 0):
			s.Drop(id)
			changed = true
		case len(held) != len(r.Keys):
			r.Keys = held
			s.put(r)
			changed = true
		}
	}
	for pool, o := range s.over {
		namespaces := namespacesOf(pool)
		scopes := slices.DeleteFunc(slices.Clone(o.Scopes), func(scope string) bool { return !inHead(scope) })
		keys := inHeadKeys(namespaces, o.Keys)
		unsigned := len(o.Keys) > 0 && len(keys) == 0
		if o.Truncated {
			unsigned = !slices.ContainsFunc(namespaces, head.HasRole)
		}
		switch {
		case len(scopes) == 0 || unsigned:
			delete(s.over, pool)
			changed = true
		case len(scopes) != len(o.Scopes) || len(keys) != len(o.Keys):
			s.over[pool] = Over{Scopes: scopes, Keys: keys, Truncated: o.Truncated}
			changed = true
		}
	}
	for host := range s.hosts {
		if !slices.Contains(servers, host) {
			delete(s.hosts, host)
			changed = true
		}
	}
	return changed
}

func namespacesOf(pool Pool) []string {
	if pool == PoolPosted {
		return bundle.RecordNamespaces()
	}
	var out []string
	for ns, p := range poolOfNamespace {
		if p == pool {
			out = append(out, ns)
		}
	}
	return out
}

func forAny(scope string, hosts []string) bool {
	return slices.ContainsFunc(hosts, func(host string) bool { return ScopeHolds(scope, host) })
}

func (s *Set) Len() int { return len(s.records) }

// Of is the kept records of host's scopes, in ascending ID order.
func (s *Set) Of(host string) []Record {
	var out []Record
	for _, r := range s.records {
		if r.For(host) {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b Record) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// All is every kept record, in ascending ID order.
func (s *Set) All() []Record {
	return slices.SortedFunc(maps.Values(s.records), func(a, b Record) int { return cmp.Compare(a.ID, b.ID) })
}

// Host is what s carries of the host called name, the zero Host for one that it holds nothing of.
func (s *Set) Host(name string) Host { return s.hosts[name] }

// SetHost records h for the host called name, and forgets the host for a zero h.
func (s *Set) SetHost(name string, h Host) {
	if h == (Host{}) {
		delete(s.hosts, name)
		return
	}
	s.hosts[name] = h
}

// NoteLacked records a tenant-wide pass that lacked each of ids, which every host of their scopes is judged by at its next
// verified report. An ID that s does not keep is passed over.
func (s *Set) NoteLacked(ids []string) {
	if len(ids) == 0 {
		return
	}
	s.passes++
	for _, id := range ids {
		if r, ok := s.records[id]; ok {
			r.Lacked = s.passes
			s.records[id] = r
		}
	}
}

// Pending is the kept records of host's scopes that a tenant-wide pass lacked since the host's last judged report, in ascending
// ID order.
func (s *Set) Pending(host string) []Record {
	judged := s.hosts[host].Judged
	return slices.DeleteFunc(s.Of(host), func(r Record) bool { return r.Lacked <= judged })
}

// MarkJudged records that a verified report of host has judged every pass that [Set.Pending] gave, and reports whether that
// changed s.
func (s *Set) MarkJudged(host string) bool {
	h := s.hosts[host]
	if h.Judged == s.passes {
		return false
	}
	h.Judged = s.passes
	s.SetHost(host, h)
	return true
}

func (s *Set) Clone() *Set {
	return &Set{records: maps.Clone(s.records), hosts: maps.Clone(s.hosts), passes: s.passes, filled: maps.Clone(s.filled), over: maps.Clone(s.over)}
}
