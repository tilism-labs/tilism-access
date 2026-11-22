//go:build unix

package syncd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
)

// chain answers Fetch from the call's fields alone, over a path of grants documents that ends at the head and 3
// records. hashes[0] is the host's applied document, whose hash the tests report.
type chain struct {
	hashes  []string
	docs    []*commonv1.Entry
	mu      sync.Mutex
	records []*commonv1.Entry
	ids     []string
	off     atomic.Bool
}

func (c *chain) post(e *commonv1.Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := bundle.RecordID(e.Object)
	at, _ := slices.BinarySearch(c.ids, id)
	c.ids = slices.Insert(c.ids, at, id)
	c.records = slices.Insert(c.records, at, e)
}

func newChain(n, size int) *chain {
	c := &chain{}
	for i := 0; i <= n; i++ {
		d := &commonv1.Entry{Object: append(fmt.Appendf(nil, "document %d", i), bytes.Repeat([]byte{'.'}, size)...)}
		c.docs = append(c.docs, d)
		c.hashes = append(c.hashes, bundle.RecordID(d.Object))
	}
	for i := range 3 {
		c.records = append(c.records, &commonv1.Entry{Object: fmt.Appendf(nil, "record %d", i)})
	}
	slices.SortFunc(c.records, func(a, b *commonv1.Entry) int {
		return strings.Compare(bundle.RecordID(a.Object), bundle.RecordID(b.Object))
	})
	for _, r := range c.records {
		c.ids = append(c.ids, bundle.RecordID(r.Object))
	}
	return c
}

func (c *chain) answer(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
	if c.off.Load() {
		return nil, failWith(connect.CodeFailedPrecondition)
	}
	from := req.GetPrevious()
	if req.After != nil {
		from = req.GetAfter()
	}
	at, head := slices.Index(c.hashes, from), len(c.hashes)-1
	if at >= 0 && at < head {
		return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: c.docs[at+1]}}, nil
	}
	var above []*commonv1.Entry
	c.mu.Lock()
	for i, id := range c.ids {
		if id > req.GetAfterRecord() {
			above = append(above, c.records[i])
		}
	}
	c.mu.Unlock()
	if len(above) > 0 {
		return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{Entries: above}}}, nil
	}
	if at == head && req.After != nil {
		return &hostsyncv1.FetchResponse{}, nil
	}
	return nil, failWith(connect.CodeFailedPrecondition)
}

func waitStaged(t *testing.T, f *fixture, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		names, err := os.ReadDir(f.path("sync"))
		if err != nil {
			t.Fatal(err)
		}
		staged := 0
		for _, e := range names {
			if strings.HasPrefix(e.Name(), ".inbox.") {
				staged++
			}
		}
		if staged >= n {
			return
		}
	}
	t.Fatalf("sync/ held fewer than %d staged files in 5 s", n)
}

func TestARoundThatStopsAtTheCapsResumesAfterItsLastDocumentOnlyWhileTheAppliedDocumentStands(t *testing.T) {
	type step = func(f *fixture, s *syncd, w *watch, c *chain)
	for _, r := range []struct {
		name     string
		docs     int
		size     int
		cut      bool
		first    end
		between  step
		resumeAt int
		records  bool
	}{
		{"a rolled-back host, whose report never changes", 20, 0, false, endCap,
			func(f *fixture, _ *syncd, _ *watch, _ *chain) { f.drain() }, 16, true},
		{"a host that reports the same hash again", 20, 0, false, endCap,
			func(f *fixture, _ *syncd, _ *watch, c *chain) { f.drain(); f.report(c.hashes[0]) }, 16, true},
		{"a round of documents that stopped at the byte cap", 3, 3 << 20, false, endCap,
			func(f *fixture, _ *syncd, _ *watch, _ *chain) { f.drain() }, 2, false},
		{"a round that found apply has not drained the last batch", 20, 0, false, endCap,
			func(f *fixture, s *syncd, w *watch, _ *chain) {
				if e, err := s.round(f.t.Context(), w); e != endBusy || err != nil {
					f.t.Fatalf("the round in between ended on %q, %v; want busy", e, err)
				}
				f.drain()
			}, 16, false},
		{"an applied hash that moved", 20, 0, false, endCap,
			func(f *fixture, _ *syncd, _ *watch, c *chain) { f.drain(); f.report(c.hashes[3]) }, 0, false},
		{"a round that reached the head", 2, 0, false, endNothing,
			func(f *fixture, _ *syncd, _ *watch, _ *chain) { f.drain() }, 0, false},
		{"a round that left the chain", 20, 0, false, endCap,
			func(f *fixture, s *syncd, w *watch, c *chain) {
				f.drain()
				c.off.Store(true)
				if e, err := s.round(f.t.Context(), w); e != endOffChain || err != nil {
					f.t.Fatalf("the round in between ended on %q, %v; want off-chain", e, err)
				}
				c.off.Store(false)
			}, 0, false},
		{"a delivery that was cut", 20, 0, true, "",
			func(f *fixture, _ *syncd, _ *watch, _ *chain) { f.status(false) }, 0, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			c := newChain(r.docs, r.size)
			k.fetch = c.answer
			f.point(k)
			f.report(c.hashes[0])
			s, w := f.start()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if r.cut {
				f.status(true)
				done := make(chan error, 1)
				go func() { _, err := s.round(ctx, w); done <- err }()
				waitStaged(t, f, wire.MaxFiles)
				cancel()
				if err := <-done; err == nil {
					t.Fatal("round 1 gave no error, so its delivery was not cut")
				}
			} else if e, err := s.round(ctx, w); e != r.first || err != nil {
				t.Fatalf("round 1 ended on %q, %v; want %q", e, err, r.first)
			}
			r.between(f, s, w, c)
			before, _, _ := k.seen()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			fetches, _, _ := k.seen()
			want := ""
			if r.resumeAt > 0 {
				want = c.hashes[r.resumeAt]
			}
			if got := fetches[len(before)].GetAfter(); got != want {
				t.Errorf("the round's first call asked after %q, want %q", got, want)
			}
			if r.records {
				got := 0
				for _, e := range f.drain().Items {
					if e.Kind == wire.KindRevocation {
						got++
					}
				}
				if got != len(c.records) {
					t.Errorf("apply was given %d records, want %d", got, len(c.records))
				}
			}
		})
	}
}

func TestAnOffChainHostGetsARecordThatSortsBelowItsCursor(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	c := newChain(0, 0)
	k.fetch = c.answer
	f.point(k)
	f.report(c.hashes[0])
	s, w := f.start()
	var delivered [][]byte
	round := func() {
		t.Helper()
		if e, err := s.round(t.Context(), w); e != endOffChain || err != nil {
			t.Fatalf("the round ended on %q, %v; want off-chain", e, err)
		}
		for _, e := range f.drain().Items {
			delivered = append(delivered, e.Object)
		}
	}
	round()
	late := &commonv1.Entry{Object: []byte("late record")}
	for i := 0; bundle.RecordID(late.Object) >= c.ids[len(c.ids)-1]; i++ {
		late.Object = fmt.Appendf(nil, "late record %d", i)
	}
	c.post(late)
	round()
	round()
	if !slices.ContainsFunc(delivered, func(o []byte) bool { return bytes.Equal(o, late.Object) }) {
		t.Error("the record below the cursor never reached apply")
	}
}
