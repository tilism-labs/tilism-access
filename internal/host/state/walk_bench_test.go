package state

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// fullStoreRecords is the legal worst case of a host's store.
const fullStoreRecords = 350_000

type benchWorld struct {
	tb        testing.TB
	g         bundle.Grants
	narrowing ssh.PublicKey
	admin     ssh.PublicKey
}

func newBenchWorld(tb testing.TB) benchWorld {
	tb.Helper()
	key := func(name string) (ssh.PublicKey, string) {
		seed := sha256.Sum256([]byte("tlmaccess walk benchmark key " + name))
		k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
		if err != nil {
			tb.Fatal(err)
		}
		return k, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	admin, adminLine := key("admin")
	_, ca := key("routine")
	narrowing, line := key("narrowing")
	return benchWorld{tb: tb, narrowing: narrowing, admin: admin, g: bundle.Grants{Tenant: testTenant, Server: "s1", Version: 1, Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(adminLine), AdminThreshold: 1, RoutineCA: ca, NarrowingKey: line}}
}

func (w benchWorld) raw(i int) []byte {
	w.tb.Helper()
	rev := bundle.Revocation{Tenant: w.g.Tenant, Role: "narrowing", Scope: "server:" + w.g.Server, TS: uint64(i + 1), //nolint:gosec // not negative
		Add: bundle.NewList(bundle.Target{CA: w.g.RoutineCA, Serial: 1<<40 + uint64(i), NotAfter: 2_000_000_000})} //nolint:gosec // not negative
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeNarrowing, rev)
	if err != nil {
		w.tb.Fatal(err)
	}
	return raw
}

func (w benchWorld) retire(i int, target bundle.Stored) bundle.Stored {
	w.tb.Helper()
	rev := bundle.Revocation{Tenant: w.g.Tenant, Role: "owner", Scope: "server:" + w.g.Server, TS: uint64(i + 1), //nolint:gosec // not negative
		Retire: bundle.NewList(target.ID)}
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
	if err != nil {
		w.tb.Fatal(err)
	}
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: bundle.NamespaceRevokeOwner, Signers: []ssh.PublicKey{w.admin},
		Load: func() ([]byte, error) { return raw, nil }}
}

func (w benchWorld) stored(i int) bundle.Stored {
	raw := w.raw(i)
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: bundle.NamespaceRevokeNarrowing, Signers: []ssh.PublicKey{w.narrowing},
		Load: func() ([]byte, error) { return raw, nil }}
}

// BenchmarkARangeOfAFullStoreOnDisk times 1 range of [Store.Records] over a store of fullStoreRecords record files. Run
// it through the build container, never on the host; it needs about 1.5 GB of scratch, which TLMACCESS_TEST_SCRATCH has
// to hold.
func BenchmarkARangeOfAFullStoreOnDisk(b *testing.B) {
	dir := b.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a state directory is traversable by its owner
		b.Fatal(err)
	}
	records := filepath.Join(dir, recordsDir)
	if err := os.Mkdir(records, 0o700); err != nil {
		b.Fatal(err)
	}
	w := newBenchWorld(b)
	sig := bytes.Repeat([]byte("s"), 330)
	for i := range fullStoreRecords {
		in := verify.Signed{Raw: w.raw(i), Sigs: [][]byte{sig}}
		id, enc, err := verify.EncodeKept(verify.Kept{Signed: in, Namespace: bundle.NamespaceRevokeNarrowing, Signers: []ssh.PublicKey{w.narrowing}})
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(records, id+recordSuffix), enc, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	s, err := Open(dir, &runnertest.Fake{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	start := time.Now()
	n := 0
	for st, err := range s.Records(b.Context()) {
		if err != nil {
			b.Fatal(err)
		}
		if st.ID == "" {
			b.Fatal("a record without an ID")
		}
		n++
	}
	b.ReportMetric(time.Since(start).Seconds(), "seconds")
	if n != fullStoreRecords {
		b.Fatalf("the range gave %d records; want %d", n, fullStoreRecords)
	}
}

func BenchmarkRangesOfAWalk(b *testing.B) {
	w := newBenchWorld(b)
	held := make([]bundle.Stored, 100)
	for i := range held {
		held[i] = w.stored(i)
	}
	for i := range 10 {
		held = append(held, w.retire(1000+i, held[20+i]))
	}
	mark := time.Unix(1_900_000_000, 0)
	counted := func(ranges *int) iter.Seq2[bundle.Stored, error] {
		return func(yield func(bundle.Stored, error) bool) {
			*ranges++
			for _, st := range held {
				if !yield(st, nil) {
					return
				}
			}
		}
	}
	walks := []struct {
		name string
		do   func(recs iter.Seq2[bundle.Stored, error]) error
	}{
		{"digest", func(recs iter.Seq2[bundle.Stored, error]) error {
			_, err := bundle.DigestOf(w.g, recs, mark)
			return err
		}},
		{"batch", func(recs iter.Seq2[bundle.Stored, error]) error {
			out, err := bundle.ReadmitStored(w.g, held[:16], recs, mark)
			for i, a := range out {
				if err == nil && a.Err != nil {
					err = fmt.Errorf("candidate %d: %w", i, a.Err)
				}
			}
			return err
		}},
	}
	for _, walk := range walks {
		b.Run(walk.name, func(b *testing.B) {
			var ranges int
			if err := walk.do(counted(&ranges)); err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(ranges), "ranges")
		})
	}
}
