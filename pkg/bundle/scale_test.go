package bundle

import (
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
