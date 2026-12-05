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

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// MaxRecords is above what 1 host's check keeps, so a store past it can't run rather than grow without end, and [Save]
// refuses a file past MaxFile whatever it holds. The records kept by their ID as refused have a room of their own, so that
// the record that the bound refuses always fits by its ID.
const (
	MaxRecords     = 40_000
	MaxFile        = 32 << 20
	maxRecordBytes = MaxFile - 1<<20
	maxRefused     = bundle.MaxHostRecords
)

var refusedRoom = maxRefused * encodedSize(Record{
	ID: "sha256:" + strings.Repeat("f", 64), Scope: names.ScopeServerPrefix + strings.Repeat("a", 64), Posted: true, Spends: math.MaxInt64, Refused: true,
})

// ErrUnreadable is a kept set that can't be read or is past its bounds, which no check judges a host by.
var ErrUnreadable = errors.New("the records that this device has seen can't be read")

// Record is 1 kept record, whole with Namespace, Object and the verified Keys, or by its ID alone with Spends, the latest
// `not_after` of its entries in Unix seconds, or 0 when no mark spends it. Refused is one kept by its ID because the set's bound
// refused it whole, which leaves the hosts of its scope past the bound while it is kept so.
type Record struct {
	ID        string   `json:"id"`
	Scope     string   `json:"scope"`
	Posted    bool     `json:"posted,omitempty"`
	Namespace string   `json:"namespace,omitempty"`
	Keys      []string `json:"keys,omitempty"`
	Object    []byte   `json:"object,omitempty"`
	Spends    int64    `json:"spends,omitempty"`
	Refused   bool     `json:"refused,omitempty"`
	Lacked    uint64   `json:"lacked,omitempty"`
}

func (r Record) Whole() bool { return r.Object != nil }

func (r Record) For(host string) bool { return ScopeHolds(r.Scope, host) }

// ScopeHolds reports whether a record of scope is for host, which is the 1 reading of a record's scope here.
func ScopeHolds(scope, host string) bool {
	return scope == names.ScopeTenant || scope == names.ScopeServerPrefix+host
}

// Host is what the check carries of 1 host between runs. Key is the report key in wire form whose reports gave Mark, the
// `time_mark` of the latest such report that verified, which spends kept records.
type Host struct {
	Key    string `json:"key,omitempty"`
	Mark   uint64 `json:"mark,omitempty"`
	Behind int64  `json:"behind,omitempty"`
	Judged uint64 `json:"judged,omitempty"`
}

type Set struct {
	records     map[string]Record
	hosts       map[string]Host
	passes      uint64
	size        int
	refused     int
	refusedSize int
	lost        map[string]bool
}

func newSet() *Set {
	return &Set{records: map[string]Record{}, hosts: map[string]Host{}, lost: map[string]bool{}}
}

type file struct {
	V       int             `json:"v"`
	Records []Record        `json:"records"`
	Hosts   map[string]Host `json:"hosts"`
	Passes  uint64          `json:"passes,omitempty"`
	Lost    []string        `json:"lost,omitempty"`
}

// Load reads the kept set from the owner state directory owner. A file that is not there is an empty set, and any other
// failure, a file past [MaxFile] or [MaxRecords] included, wraps [ErrUnreadable]. A record that the bound refused stays kept
// by its ID, whatever room the set has now.
func Load(owner string) (*Set, error) {
	raw, err := localstate.ReadFile(filepath.Join(owner, localstate.KeptFile), MaxFile)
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
	maps.Copy(s.hosts, f.Hosts)
	for _, scope := range f.Lost {
		s.lost[scope] = true
	}
	return s, nil
}

// check holds f to the grammar that [Save] writes: version 1, with at most [MaxRecords] records in ascending ID order.
func (f file) check() error {
	switch {
	case f.V != 1:
		return fmt.Errorf("its version is %d, and this Tilism Access reads 1", f.V)
	case len(f.Records) > MaxRecords:
		return fmt.Errorf("it holds %d records, over the %d that it may", len(f.Records), MaxRecords)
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
	last = ""
	for _, scope := range f.Lost {
		if !names.ValidScope(scope) || scope <= last {
			return errors.New("it holds a scope past its bound that names neither the tenant nor a server, or the scopes do not ascend")
		}
		last = scope
	}
	return nil
}

func (r Record) check() error {
	switch {
	case !names.ValidPreviousHash(r.ID):
		return errors.New("its ID is not sha256: and 64 hex digits")
	case !names.ValidScope(r.Scope):
		return errors.New("its scope names neither the tenant nor a server")
	case !r.Whole():
		if (r.Posted && !r.Refused) || r.Namespace != "" || len(r.Keys) > 0 || r.Spends < 0 {
			return errors.New("a record kept by its ID holds more than its scope and spend")
		}
		return nil
	case !slices.Contains(bundle.RecordNamespaces(), r.Namespace):
		return errors.New("its namespace is not a record's")
	case bundle.RecordID(r.Object) != r.ID:
		return errors.New("its bytes are not those of its ID")
	case r.Spends != 0 || r.Refused:
		return errors.New("a whole record holds a spend of its own or is refused")
	case len(r.Object) > commonv1.MaxRecordObject:
		return fmt.Errorf("its bytes are over the %d of a record", commonv1.MaxRecordObject)
	case len(r.Keys) > sshsig.MaxSignatures:
		return fmt.Errorf("it names more verified keys than the %d signatures of a record", sshsig.MaxSignatures)
	}
	for _, line := range r.Keys {
		if _, err := names.KeyLine(line); err != nil {
			return err
		}
	}
	return nil
}

// Save writes s in place of the file, under the owner lock that the caller holds. A set past [MaxRecords] or [MaxFile] is an
// error and writes nothing, because a file that [Load] refuses would leave every check unable to run.
func Save(owner string, s *Set) error {
	f := file{V: 1, Records: s.All(), Hosts: s.hosts, Passes: s.passes, Lost: slices.Sorted(maps.Keys(s.lost))}
	if len(f.Records) > MaxRecords {
		return fmt.Errorf("kept: %d records are over the %d that the file holds", len(f.Records), MaxRecords)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("kept: %w", err)
	}
	if len(raw)+1 > MaxFile {
		return fmt.Errorf("kept: %d bytes are over the %d that the file holds", len(raw)+1, MaxFile)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.KeptFile), append(raw, '\n'))
}

// Posted keeps each of entries whose scope is for a server of servers, records of tenant that this device posted and the service
// took with STORED or DUPLICATE, whole and marked as posted, under the owner lock that the caller holds. A record of another
// tenant or whose bytes do not read in its first signature's namespace is not kept, and a set that can't be read or saved is the
// error.
func Posted(owner, tenant string, servers []string, entries []*commonv1.Entry) error {
	s, err := Load(owner)
	if err != nil {
		return err
	}
	changed := false
	for _, e := range entries {
		r, ok := postedRecord(tenant, e)
		if !ok {
			continue
		}
		if prev, had := s.records[r.ID]; had {
			if prev.Posted && prev.Whole() {
				continue
			}
			r.Keys, r.Lacked = prev.Keys, prev.Lacked
		}
		s.Put(r, servers)
		changed = true
	}
	if !changed {
		return nil
	}
	return Save(owner, s)
}

func postedRecord(tenant string, e *commonv1.Entry) (Record, bool) {
	if len(e.GetSigs()) == 0 {
		return Record{}, false
	}
	ns, err := sshsig.Namespace(e.GetSigs()[0])
	if err != nil {
		return Record{}, false
	}
	obj := e.GetObject()
	id := bundle.RecordID(obj)
	k, err := bundle.KeptOf(bundle.Stored{ID: id, Namespace: ns, Load: func() ([]byte, error) { return obj, nil }})
	if err != nil || k.Rev.Tenant != tenant {
		return Record{}, false
	}
	r := Record{ID: id, Scope: k.Rev.Scope, Posted: true, Namespace: ns, Object: obj}
	return r, r.check() == nil
}

func (s *Set) Get(id string) (Record, bool) {
	r, ok := s.records[id]
	return r, ok
}

// Put keeps r in place of any record with its ID, and reports whether it kept r as it is. A record that would take the set past
// its bound ([Set.room]) is refused before it is added, so that [Save] never writes a file that [Load] refuses.
func (s *Set) Put(r Record, hosts []string) bool {
	if !forAny(r.Scope, hosts) {
		return false
	}
	if s.room(r) {
		s.put(r)
		return true
	}
	if prev, had := s.records[r.ID]; had && prev.Whole() {
		return false
	}
	if stub := r.refused(); r.Whole() && s.room(stub) {
		s.put(stub)
		return false
	}
	s.lost[r.Scope] = true
	return false
}

// room reports whether s has room for r in place of any record with its ID. The refused records have a room of their own,
// [maxRefused] records in [refusedRoom] bytes, so that a record that the bound refuses always fits by its ID.
func (s *Set) room(r Record) bool {
	records, bytes := MaxRecords-maxRefused, maxRecordBytes-refusedRoom
	if r.Refused {
		records, bytes = maxRefused, refusedRoom
	}
	held, size := s.filled(r.Refused)
	count, after := held+1, size+encodedSize(r)
	if prev, had := s.records[r.ID]; had && prev.Refused == r.Refused {
		count, after = count-1, after-encodedSize(prev)
	}
	return count <= max(held, records) && after <= max(size, bytes)
}

func (s *Set) filled(refused bool) (records, bytes int) {
	if refused {
		return s.refused, s.refusedSize
	}
	return len(s.records) - s.refused, s.size - s.refusedSize
}

func (s *Set) put(r Record) {
	s.Drop(r.ID)
	s.records[r.ID] = r
	s.count(r, 1)
}

func (s *Set) count(r Record, sign int) {
	size := sign * encodedSize(r)
	s.size += size
	if r.Refused {
		s.refused, s.refusedSize = s.refused+sign, s.refusedSize+size
	}
}

// refused is r, a whole record, kept by its ID as one that the bound refused. A mark never spends a record whose bytes do
// not read, so that such a record stays.
func (r Record) refused() Record {
	stub := Record{ID: r.ID, Scope: r.Scope, Posted: r.Posted, Refused: true, Lacked: r.Lacked}
	obj := r.Object
	if k, err := bundle.KeptOf(bundle.Stored{ID: r.ID, Namespace: r.Namespace, Load: func() ([]byte, error) { return obj, nil }}); err == nil {
		stub.Spends = SpendsOf(k.Rev)
	}
	return stub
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

// PastBound reports whether a record of host's scopes is kept only by its ID because the bound refused it, or was lost at the
// bound. host's check can't run then, because without that record's bytes its digest does not say what the host should hold.
func (s *Set) PastBound(host string) bool {
	for scope := range s.lost {
		if ScopeHolds(scope, host) {
			return true
		}
	}
	for _, r := range s.records {
		if r.Refused && r.For(host) {
			return true
		}
	}
	return false
}

// encodedSize is the bytes that r takes in the file, with the comma before it, at the widest Lacked that [Set.NoteLacked] can
// give it, so that a note never takes a room past its bound.
func encodedSize(r Record) int {
	r.Lacked = math.MaxUint64
	raw, err := json.Marshal(r)
	if err != nil {
		return MaxFile + 1
	}
	return len(raw) + 1
}

func (s *Set) Drop(id string) {
	if r, ok := s.records[id]; ok {
		s.count(r, -1)
		delete(s.records, id)
	}
}

// Retain drops each kept record, scope past the bound and host that is for none of servers, the servers of the owner's
// verified head, and reports whether that changed s. The scopes past the bound and the hosts are then at most 1 for each
// server, and the tenant's scope.
func (s *Set) Retain(servers []string) bool {
	changed := false
	for id, r := range s.records {
		if !forAny(r.Scope, servers) {
			s.Drop(id)
			changed = true
		}
	}
	for scope := range s.lost {
		if !forAny(scope, servers) {
			delete(s.lost, scope)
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
	return &Set{records: maps.Clone(s.records), hosts: maps.Clone(s.hosts), passes: s.passes, size: s.size, refused: s.refused, refusedSize: s.refusedSize, lost: maps.Clone(s.lost)}
}
