package bundle

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	quorumRoom    = netTimes * capNarrowing
	ownerRoom     = netTimes * capNarrowing
	narrowingRoom = netTimes * capNarrowing
	agentRoom     = netTimes * capAgent
	delegateRoom  = netTimes * capDelegate
	delegateTotal = MaxHostRecords - ownerRoom - narrowingRoom
	fullStoreSize = quorumRoom + ownerRoom + narrowingRoom + agentRoom + delegateTotal
	owners        = quorumRoom + ownerRoom
)

// A role may have this many entries in force, less 1 for the record that the admit benchmark adds.
const (
	narrowingInForce = capNarrowing - 1
	agentInForce     = capAgent
	delegateInForce  = capDelegate
)

type fullStore struct {
	g         Grants
	full      bool
	n         int
	quorum    []ssh.PublicKey
	one       []ssh.PublicKey
	narrowing []ssh.PublicKey
	agent     []ssh.PublicKey
	delegates []string
	keys      map[string][]ssh.PublicKey
	roomEnds  []int
	roles     []string
	retired   []int
}

func newFullStore(tb testing.TB, g Grants, full bool) *fullStore {
	tb.Helper()
	key := func(line string) []ssh.PublicKey {
		k, err := names.KeyLine(line)
		if err != nil {
			tb.Fatal(err)
		}
		return []ssh.PublicKey{k}
	}
	f := &fullStore{g: g, full: full, keys: map[string][]ssh.PublicKey{}}
	for i, line := range g.AdminKeys.All() {
		if i < int(g.AdminThreshold) { //nolint:gosec // at most 15
			f.quorum = append(f.quorum, key(line)...)
		}
	}
	f.one = f.quorum[:1]
	f.narrowing, f.agent = key(g.NarrowingKey), key(g.ReadKeys.At(0))
	for d := range g.Delegations.All() {
		if len(f.delegates) < 5 {
			f.delegates = append(f.delegates, d.Name)
			f.keys[d.Name] = key(d.Value.Keys.At(0))
		}
	}
	type room struct {
		role          string
		size, inForce int
	}
	rooms := []room{{"narrowing", narrowingRoom, narrowingInForce}, {"agent", agentRoom, agentInForce}}
	for i, d := range f.delegates {
		rooms = append(rooms, room{"delegated:" + d, min(delegateRoom, delegateTotal-i*delegateRoom), delegateInForce})
	}
	others, end := 0, 0
	for _, r := range rooms {
		size := r.size
		if !full {
			size = r.inForce
		}
		for j := range size {
			if j >= r.inForce {
				f.retired = append(f.retired, owners+others+j)
			}
		}
		others += size
		end += size
		f.roomEnds, f.roles = append(f.roomEnds, end), append(f.roles, r.role)
	}
	f.n = owners + others
	if len(f.delegates) < 5 || full && f.n != fullStoreSize {
		tb.Fatalf("the full store has %d records and %d delegates; want %d and 5", f.n, len(f.delegates), fullStoreSize)
	}
	return f
}

func (f *fullStore) record(i int) (Revocation, []ssh.PublicKey) {
	rev := Revocation{Tenant: f.g.Tenant, Scope: "server:" + f.g.Server, TS: uint64(i)} //nolint:gosec // not negative
	if i < owners {
		rev.Role = "owner"
		signers := f.quorum
		if i >= quorumRoom {
			signers = f.one
		}
		switch {
		case f.full && i < len(f.retired):
			rev.Retire = NewList(f.id(f.retired[i]))
		case f.full || i%10 == 0:
			target := sha256.Sum256([]byte(strconv.Itoa(i)))
			rev.Retire = NewList("sha256:" + hex.EncodeToString(target[:]))
		default:
			rev.Add = NewList(Target{CA: f.g.RoutineCA, Serial: uint64(i) + 1}) //nolint:gosec // not negative
		}
		return rev, signers
	}
	p := i - owners
	k := 0
	for p >= f.roomEnds[k] {
		k++
	}
	rev.Role = f.roles[k]
	rev.Add = NewList(Target{CA: f.g.RoutineCA, Serial: uint64(i) + 1, NotAfter: 2_000_000_000})
	switch rev.Role {
	case "narrowing":
		return rev, f.narrowing
	case "agent":
		return rev, f.agent
	}
	return rev, f.keys[rev.Role[len(delegatedPrefix):]]
}

func (f *fullStore) id(i int) string {
	rev, _ := f.record(i)
	raw, err := canon.Encode(&rev)
	if err != nil {
		panic(err)
	}
	return RecordID(raw)
}

// diskStore is a store on disk, read as a host reads its own, so that iterating the store allocates what listing a
// directory does and not what encoding every record again would.
type diskStore struct {
	index, data string
	n           int
	sets        [][]ssh.PublicKey
}

const indexEntry = 48

func (f *fullStore) toDisk(tb testing.TB, dir string) *diskStore {
	tb.Helper()
	d := &diskStore{index: filepath.Join(dir, "index"), data: filepath.Join(dir, "data"), n: f.n,
		sets: [][]ssh.PublicKey{f.quorum, f.one, f.narrowing, f.agent}}
	for _, name := range f.delegates {
		d.sets = append(d.sets, f.keys[name])
	}
	idx, err := os.Create(d.index)
	if err != nil {
		tb.Fatal(err)
	}
	data, err := os.Create(d.data)
	if err != nil {
		tb.Fatal(err)
	}
	wi, wd := bufio.NewWriter(idx), bufio.NewWriter(data)
	var offset uint64
	for i := range f.n {
		rev, _ := f.record(i)
		raw, err := canon.Encode(&rev)
		if err != nil {
			tb.Fatal(err)
		}
		who := byte(0)
		switch {
		case rev.Role == "owner" && i >= quorumRoom:
			who = 1
		case rev.Role == "narrowing":
			who = 2
		case rev.Role == "agent":
			who = 3
		case rev.Role != "owner":
			who = byte(4 + slices.Index(f.delegates, rev.Role[len(delegatedPrefix):])) //nolint:gosec // a few delegates
		}
		var e [indexEntry]byte
		copy(e[:32], idKeyOf(RecordID(raw)))
		binary.BigEndian.PutUint64(e[32:], offset)
		binary.BigEndian.PutUint32(e[40:], uint32(len(raw))) //nolint:gosec // a record is at most 64 KiB
		e[44] = who
		e[45] = map[string]byte{"owner": 0, "narrowing": 1, "agent": 2}[rev.Role]
		if rev.Role != "owner" && rev.Role != "narrowing" && rev.Role != "agent" {
			e[45] = 3
		}
		_, _ = wi.Write(e[:])
		_, _ = wd.Write(raw)
		offset += uint64(len(raw))
	}
	for _, w := range []*bufio.Writer{wi, wd} {
		if err := w.Flush(); err != nil {
			tb.Fatal(err)
		}
	}
	if err := errors.Join(idx.Close(), data.Close()); err != nil {
		tb.Fatal(err)
	}
	return d
}

func idKeyOf(id string) []byte {
	k := idKey(id)
	return k[:]
}

func (d *diskStore) stream(tb testing.TB, onLoad func(i int)) iter.Seq2[Stored, error] {
	namespaces := []string{NamespaceRevokeOwner, NamespaceRevokeNarrowing, NamespaceRevokeAgent, NamespaceRevokeDelegated}
	return func(yield func(Stored, error) bool) {
		idx, err := os.Open(d.index)
		if err != nil {
			yield(Stored{}, err)
			return
		}
		defer func() { _ = idx.Close() }()
		data, err := os.Open(d.data)
		if err != nil {
			yield(Stored{}, err)
			return
		}
		defer func() { _ = data.Close() }()
		in := bufio.NewReaderSize(idx, 1<<16)
		var e [indexEntry]byte
		for i := range d.n {
			if _, err := io.ReadFull(in, e[:]); err != nil {
				yield(Stored{}, err)
				return
			}
			offset, length := binary.BigEndian.Uint64(e[32:]), binary.BigEndian.Uint32(e[40:])
			st := Stored{ID: idString([32]byte(e[:32])), Namespace: namespaces[e[45]], Signers: d.sets[e[44]], Load: func() ([]byte, error) {
				if onLoad != nil {
					onLoad(i)
				}
				raw := make([]byte, length)
				_, err := data.ReadAt(raw, int64(offset)) //nolint:gosec // an offset in a file of 100 MB
				return raw, err
			}}
			if !yield(st, nil) {
				return
			}
		}
	}
}

// BenchmarkFullStoreBesideTwoGrantsDocuments measures the heap of apply's walks over a full host store beside 2 of the largest legal grants documents, under GOMEMLIMIT
// of 80 MiB.
func BenchmarkFullStoreBesideTwoGrantsDocuments(b *testing.B) {
	const mib = 1 << 20
	for _, mix := range []struct {
		name string
		full bool
	}{{"rooms-in-force", false}, {"full", true}} {
		for _, walk := range []string{"digest", "admit", "batch", "readmit"} {
			b.Run(mix.name+"/"+walk, func(b *testing.B) {
				limit := int64(48)
				if v, err := strconv.ParseInt(os.Getenv("TLMACCESS_BENCH_LIMIT_MIB"), 10, 64); err == nil {
					limit = v
				}
				if limit > 0 {
					debug.SetMemoryLimit(limit * mib)
				}
				defer debug.SetMemoryLimit(-1)
				var applied, next *Grants
				func() {
					raw := rsaMaxGrantsRaw(b)
					var err error
					if applied, _, err = decodeGrants(KindGrants, raw); err != nil {
						b.Fatal(err)
					}
					if os.Getenv("TLMACCESS_BENCH_DOCS") != "1" {
						if next, _, err = decodeGrants(KindGrants, raw); err != nil {
							b.Fatal(err)
						}
					}
				}()
				store := newFullStore(b, *applied, mix.full)
				disk := store.toDisk(b, b.TempDir())
				docs := live()
				var before runtime.MemStats
				runtime.ReadMemStats(&before)
				var peakLive, peakInUse uint64
				stop, done := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					for {
						select {
						case <-stop:
							return
						case <-time.After(5 * time.Millisecond):
							var m runtime.MemStats
							runtime.ReadMemStats(&m)
							peakInUse = max(peakInUse, m.HeapInuse)
						}
					}
				}()
				sample := func(i int) {
					if i%600 == 0 {
						peakLive = max(peakLive, live())
					}
				}
				start := time.Now()
				var err error
				switch walk {
				case "digest":
					var set Set
					if set, err = DigestOf(*applied, disk.stream(b, sample), hostNow); err == nil && set.Len() != store.n {
						b.Fatalf("the set holds %d records; want %d", set.Len(), store.n)
					}
				case "admit":
					rev := Revocation{Tenant: applied.Tenant, Role: "narrowing", Scope: "server:" + applied.Server, TS: 1,
						Add: NewList(Target{CA: applied.RoutineCA, Serial: 1 << 40, NotAfter: 2_000_000_000})}
					s := newScope(*applied)
					_, err = admitFrom(s, newAdmitSource(s, disk.stream(b, sample)), rev, "sha256:"+hexZeros(), store.narrowing, hostNow)
				case "batch":
					in := make([]cand, 16)
					for i := range in {
						rev := Revocation{Tenant: applied.Tenant, Role: "narrowing", Scope: "server:" + applied.Server, TS: uint64(i + 1),
							Add: NewList(Target{CA: applied.RoutineCA, Serial: 1<<40 + uint64(i), NotAfter: 2_000_000_000})}
						in[i] = cand{rev: rev, id: fmt.Sprintf("sha256:%064x", i+1), keys: store.narrowing}
					}
					s := newScope(*applied)
					var out []Admission
					if out, err = admitBatch(s, newAdmitSource(s, disk.stream(b, sample)), nil, in, hostNow); err == nil && len(out) != len(in) {
						b.Fatalf("%d verdicts for %d candidates", len(out), len(in))
					}
				case "readmit":
					rd := NewReadmitter(*applied, disk.stream(b, sample), hostNow)
					for batch := range 2 {
						sts := make([]Stored, 16)
						for i := range sts {
							rev := Revocation{Tenant: applied.Tenant, Role: "narrowing", Scope: "server:" + applied.Server, TS: uint64(batch*16 + i + 1),
								Add: NewList(Target{CA: applied.RoutineCA, Serial: 1<<40 + uint64(batch*16+i), NotAfter: 2_000_000_000})}
							raw, encErr := canon.Encode(&rev)
							if encErr != nil {
								b.Fatal(encErr)
							}
							sts[i] = Stored{ID: RecordID(raw), Namespace: NamespaceRevokeNarrowing, Signers: store.narrowing, Load: func() ([]byte, error) { return raw, nil }}
						}
						var out []Admission
						if out, err = rd.Readmit(sts); err == nil && len(out) != len(sts) {
							b.Fatalf("%d verdicts for %d candidates", len(out), len(sts))
						}
						if err != nil {
							break
						}
					}
					peakLive = max(peakLive, live())
					runtime.KeepAlive(rd)
				}
				elapsed := time.Since(start)
				close(stop)
				<-done
				if err != nil {
					b.Fatal(err)
				}
				runtime.KeepAlive(next)
				runtime.KeepAlive(applied)
				var after runtime.MemStats
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(docs)/mib, "2docs-MiB")
				b.ReportMetric(float64(peakLive)/mib, "peak-live-MiB")
				b.ReportMetric(float64(peakInUse)/mib, "peak-inuse-MiB")
				b.ReportMetric(float64(after.NumGC-before.NumGC), "gcs")
				b.ReportMetric(100*after.GCCPUFraction, "gc-cpu-%")
				b.ReportMetric(elapsed.Seconds(), "seconds")
			})
		}
	}
}

func hexZeros() string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = '0'
	}
	return string(b)
}
