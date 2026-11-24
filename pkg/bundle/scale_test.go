package bundle

import (
	"errors"
	"iter"
	"runtime"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

func room(g Grants, n int, onLoad func(i int)) iter.Seq2[Stored, error] {
	var signers []ssh.PublicKey
	for _, line := range g.AdminKeys.All() {
		if k, err := names.KeyLine(line); err == nil && len(signers) < int(g.AdminThreshold) { //nolint:gosec // at most 15
			signers = append(signers, k)
		}
	}
	return func(yield func(Stored, error) bool) {
		for i := range n {
			rev := Revocation{
				Tenant: g.Tenant, Role: "owner", Scope: "server:" + g.Server, TS: uint64(i),
				Add: NewList(Target{CA: g.RoutineCA, Serial: uint64(i) + 1}),
			}
			raw, err := canon.Encode(&rev)
			if err != nil {
				yield(Stored{}, err)
				return
			}
			st := Stored{ID: RecordID(raw), Namespace: NamespaceRevokeOwner, Signers: signers, Load: func() ([]byte, error) {
				if onLoad != nil {
					onLoad(i)
				}
				return raw, nil
			}}
			if !yield(st, nil) {
				return
			}
		}
	}
}

func live() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

type capRoom struct {
	role, namespace string
	signers         []ssh.PublicKey
	size            int
}

func keyOf(t testing.TB, line string) []ssh.PublicKey {
	t.Helper()
	k, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return []ssh.PublicKey{k}
}

func capRooms(t testing.TB, g Grants) []capRoom {
	t.Helper()
	rooms := []capRoom{
		{"narrowing", NamespaceRevokeNarrowing, keyOf(t, g.NarrowingKey), capNarrowing},
		{"agent", NamespaceRevokeAgent, keyOf(t, g.ReadKeys.At(0)), capAgent},
	}
	for d := range g.Delegations.All() {
		rooms = append(rooms, capRoom{delegatedPrefix + d.Name, NamespaceRevokeDelegated, keyOf(t, d.Value.Keys.At(0)), capDelegate})
	}
	return rooms
}

func capsStore(t testing.TB, g Grants, rooms []capRoom, perRecord, owners int, onLoad func(i int)) (recs iter.Seq2[Stored, error], records, entries int) {
	t.Helper()
	admin := keyOf(t, g.AdminKeys.At(0))
	for _, r := range rooms {
		records += (r.size + perRecord - 1) / perRecord
		entries += r.size
	}
	records += owners
	var all []Stored
	emit := func(role, namespace string, signers []ssh.PublicKey, first, n int) {
		add := make([]Target, n)
		for j := range add {
			add[j] = Target{CA: g.RoutineCA, Serial: uint64(first + j + 1), NotAfter: 2_000_000_000} //nolint:gosec // not negative
		}
		rev := Revocation{Tenant: g.Tenant, Role: role, Scope: "server:" + g.Server, TS: uint64(len(all)), Add: NewList(add...)}
		raw, err := canon.Encode(&rev)
		if err != nil {
			t.Fatal(err)
		}
		at := len(all)
		all = append(all, Stored{ID: RecordID(raw), Namespace: namespace, Signers: signers, Load: func() ([]byte, error) {
			if onLoad != nil {
				onLoad(at)
			}
			return raw, nil
		}})
	}
	for _, r := range rooms {
		for first := 0; first < r.size; first += perRecord {
			emit(r.role, r.namespace, r.signers, first, min(perRecord, r.size-first))
		}
	}
	for i := range owners {
		emit("owner", NamespaceRevokeOwner, admin, i, 1)
	}
	return seq(all...), records, entries
}

func TestAReadmitterKeepsAboutASlotForEachRecordAndNothingForAnEntryInForce(t *testing.T) {
	const perRecord, fixed = 40, 512 << 10
	g := maxGrants(t, false, 100, 0)
	var base, peak uint64
	var rd *Readmitter
	store, records, entries := capsStore(t, g, capRooms(t, g), 100, 6_550, func(i int) {
		if i%1_000 == 0 {
			peak = max(peak, live())
		}
	})
	candidate := func() Stored {
		d := g.Delegations.At(0)
		k, err := names.KeyLine(d.Value.Keys.At(0))
		if err != nil {
			t.Fatal(err)
		}
		rev := Revocation{Tenant: g.Tenant, Role: delegatedPrefix + d.Name, Scope: "server:" + g.Server, TS: 1, Add: NewList(Target{CA: d.Value.Keys.At(0), ID: "n"})}
		raw, err := canon.Encode(&rev)
		if err != nil {
			t.Fatal(err)
		}
		return Stored{ID: RecordID(raw), Namespace: NamespaceRevokeDelegated, Signers: []ssh.PublicKey{k}, Load: func() ([]byte, error) { return raw, nil }}
	}()
	base = live()
	rd = NewReadmitter(g, store, hostNow)
	out, err := rd.Readmit([]Stored{candidate})
	if err != nil {
		t.Fatalf("Readmit: %v", err)
	}
	if !errors.Is(out[0].Err, ErrCap) {
		t.Fatalf("the candidate of a role at its cap got %v; want %v", out[0].Err, ErrCap)
	}
	kept := int64(live()) - int64(base) //nolint:gosec // a heap is not that large
	runtime.KeepAlive(rd)
	bound := int64(records*perRecord + fixed)
	t.Logf("kept %d bytes for %d records and %d entries in force, and held %d at the most while it built", kept, records, entries, int64(peak)-int64(base)) //nolint:gosec // a heap is not that large
	if kept > bound {
		t.Errorf("the readmitter kept %d bytes for %d records and %d entries in force; want at most %d (%d for each record)", kept, records, entries, bound, perRecord)
	}
	if grown := int64(peak) - int64(base); grown > bound { //nolint:gosec // a heap is not that large
		t.Errorf("the build held %d bytes for %d records and %d entries in force; want at most %d", grown, records, entries, bound)
	}
}

func TestDigestOfKeepsAboutASlotForEachRecord(t *testing.T) {
	const n, perRecord = 10_000, 160
	g := baseGrants()
	base := live()
	var peak uint64
	set, err := DigestOf(g, room(g, n, func(i int) {
		if i%500 == 0 {
			peak = max(peak, live())
		}
	}), hostNow)
	if err != nil {
		t.Fatalf("DigestOf: %v", err)
	}
	if set.Len() != n {
		t.Fatalf("the set holds %d records; want %d", set.Len(), n)
	}
	if grown := int64(peak) - int64(base); grown > n*perRecord { //nolint:gosec // a heap is not that large
		t.Errorf("the walk held %d bytes for %d records, %d each; want at most %d", grown, n, grown/n, perRecord)
	}
}
