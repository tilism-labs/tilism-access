package bundle

import (
	"errors"
	"fmt"
	"iter"
	"strconv"
	"testing"
)

type rdStore struct{ recs []Stored }

func newRdStore(held []Stored, batches [][]Stored) *rdStore {
	st := &rdStore{recs: append([]Stored(nil), held...)}
	for _, batch := range batches {
		for _, c := range batch {
			c.Refused = true
			st.recs = append(st.recs, c)
		}
	}
	return st
}

func (s *rdStore) seq() iter.Seq2[Stored, error] { return seq(s.recs...) }

func (s *rdStore) settle(out []Admission) {
	for _, a := range out {
		if a.Err != nil || a.Held {
			continue
		}
		for i := range s.recs {
			if s.recs[i].ID == a.Record.ID() {
				s.recs[i].Refused = false
			}
		}
	}
}

func rdRoom(t testing.TB, role string, ca, signer int, tag string, n int) []Stored {
	t.Helper()
	var out []Stored
	for first := 0; first < n; first += 400 {
		var add []Target
		for i := first; i < min(first+400, n); i++ {
			add = append(add, Target{CA: testKey(ca), ID: tag + strconv.Itoa(i)})
		}
		out = append(out, stored(t, record(role, add...), signer))
	}
	return out
}

func rdCI(t testing.TB, ts uint64, ids ...string) Stored {
	t.Helper()
	var add []Target
	for _, id := range ids {
		add = append(add, Target{CA: testKey(8), ID: id})
	}
	rev := record("delegated:ci", add...)
	rev.TS = ts
	return stored(t, rev, 8)
}

func rdCopy(t testing.TB, ts uint64, id string, orig Stored) Stored {
	t.Helper()
	rev := record("delegated:ci", Target{CA: testKey(8), ID: id, Of: Ref{Record: orig.ID}})
	rev.TS = ts
	return stored(t, rev, 8)
}

func rdOwner(t testing.TB, clear []Ref, retire ...string) Stored {
	t.Helper()
	return stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Clear: NewList(clear...), Retire: NewList(retire...)}, 1)
}

func sameVerdicts(a, b []Admission) string {
	if len(a) != len(b) {
		return fmt.Sprintf("%d verdicts, want %d", len(a), len(b))
	}
	for i := range a {
		if fmt.Sprint(a[i].Err) != fmt.Sprint(b[i].Err) || a[i].Copy != b[i].Copy || a[i].Held != b[i].Held || a[i].Record.ID() != b[i].Record.ID() {
			return fmt.Sprintf("verdict %d is %v, copy %d, held %v, record %s; want %v, copy %d, held %v, record %s", i,
				a[i].Err, a[i].Copy, a[i].Held, a[i].Record.ID(), b[i].Err, b[i].Copy, b[i].Held, b[i].Record.ID())
		}
	}
	return ""
}

func TestAReadmitterGivesEveryBatchTheVerdictsOfAWalkPerBatch(t *testing.T) {
	tgt := rdCI(t, 1, "t")
	orig := rdCI(t, 1, "z")
	retired := rdCI(t, 1, "r")
	clearsT := rdOwner(t, []Ref{{Record: tgt.ID}})
	retiresT := rdOwner(t, nil, tgt.ID)
	retiresR := rdOwner(t, nil, retired.ID)
	retiresClearer := rdOwner(t, nil, clearsT.ID)
	for _, row := range []struct {
		name    string
		held    []Stored
		batches [][]Stored
		want    [][]error
	}{
		{"1. the admissions of a batch fill a cap that the next batch meets",
			rdRoom(t, "delegated:ci", 8, 8, "x", 4_998),
			[][]Stored{{rdCI(t, 1, "a1", "a2")}, {rdCI(t, 1, "b1")}},
			[][]error{{nil}, {ErrCap}}},
		{"2. an entry that holds an of for a held entry, and the entry that a later batch admits, count each",
			append(rdRoom(t, "delegated:ci", 8, 8, "x", 4_998), rdCopy(t, 1, "z", orig)),
			[][]Stored{{orig}, {rdCI(t, 1, "d")}},
			[][]error{{nil}, {ErrCap}}},
		{"3. entries that hold an of for a retired record count, in different batches",
			append(append(rdRoom(t, "delegated:ci", 8, 8, "x", 4_999), retired), retiresR),
			[][]Stored{{rdCopy(t, 1, "r", retired)}, {rdCopy(t, 2, "r", retired)}},
			[][]error{{nil}, {ErrCap}}},
		{"4. a clear that a held owner record made before its target arrived ends nothing",
			append(rdRoom(t, "delegated:ci", 8, 8, "x", 4_999), clearsT),
			[][]Stored{{tgt}, {rdCI(t, 1, "u")}},
			[][]error{{nil}, {ErrCap}}},
		{"5. a retire that a held owner record made before its target arrived",
			append(rdRoom(t, "delegated:ci", 8, 8, "x", 4_999), retiresT),
			[][]Stored{{tgt}, {rdCI(t, 1, "u")}},
			[][]error{{nil}, {nil}}},
		{"6. a retire of an owner record that holds a clear, which acts at the price of the record's entries",
			append(rdRoom(t, "delegated:ci", 8, 8, "x", 4_998), clearsT, retiresClearer),
			[][]Stored{{tgt}, {rdCI(t, 1, "u1", "u2")}},
			[][]error{{nil}, {ErrCap}}},
		{"7. a role that first appears in a second batch, at its cap from the held records",
			rdRoom(t, "delegated:dev", 11, 11, "v", 5_000),
			[][]Stored{{rdCI(t, 1, "a")}, {stored(t, record("delegated:dev", Target{CA: testKey(11), ID: "w"}), 11)}},
			[][]error{{nil}, {ErrCap}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			ref, sub := newRdStore(row.held, row.batches), newRdStore(row.held, row.batches)
			readmitter := NewReadmitter(g, sub.seq(), hostNow)
			for b, batch := range row.batches {
				want, err := ReadmitStored(g, batch, ref.seq(), hostNow)
				if err != nil {
					t.Fatalf("batch %d: ReadmitStored: %v", b, err)
				}
				got, err := readmitter.Readmit(batch)
				if err != nil {
					t.Fatalf("batch %d: Readmit: %v", b, err)
				}
				if diff := sameVerdicts(got, want); diff != "" {
					t.Errorf("batch %d: the readmitter differs from a walk: %s", b, diff)
				}
				for i, a := range got {
					if w := row.want[b][i]; (a.Err == nil) != (w == nil) || w != nil && !errors.Is(a.Err, w) {
						t.Errorf("batch %d, record %d: %v; want %v", b, i, a.Err, w)
					}
				}
				ref.settle(want)
				sub.settle(got)
			}
		})
	}
}

func countedSeq(recs []Stored, ranges *int) iter.Seq2[Stored, error] {
	return func(yield func(Stored, error) bool) {
		*ranges++
		for _, r := range recs {
			if !yield(r, nil) {
				return
			}
		}
	}
}

func TestAReadmissionWalksTheStoreABoundedNumberOfTimes(t *testing.T) {
	const maxRanges = 4
	held := stored(t, record("narrowing", Target{CA: testKey(5), Serial: 1 << 30, NotAfter: 2_000_000_000}), 6)
	flood := func(from, n int) []Stored {
		var out []Stored
		for i := from; i < from+n; i++ {
			out = append(out, stored(t, record("narrowing", Target{CA: testKey(5), Serial: uint64(i) + 1, NotAfter: 2_000_000_000}), 6)) //nolint:gosec // not negative
		}
		return out
	}
	rev := record("narrowing", Target{CA: testKey(5), Serial: 1 << 30, NotAfter: 2_000_000_000, Of: Ref{Record: held.ID}})
	rev.TS = 2
	copies := stored(t, rev, 6)
	notHeld := stored(t, record("narrowing", Target{CA: testKey(8), ID: "outside"}), 6)
	one := -1
	for _, row := range []struct {
		name    string
		batches [][]Stored
		none    bool
		want    error
	}{
		{name: "a flood in 1 batch", batches: [][]Stored{flood(0, 6)}},
		{name: "the same flood in 3 batches that include an entry that holds an of",
			batches: [][]Stored{flood(0, 2), append(flood(2, 1), copies), flood(3, 3)}},
		{name: "candidates that fail check 3 again, which never need the store", batches: [][]Stored{{notHeld}, {notHeld}}, none: true, want: ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			sub := newRdStore([]Stored{held}, row.batches)
			ranges := 0
			readmitter := NewReadmitter(revGrants(), countedSeq(sub.recs, &ranges), hostNow)
			for b, batch := range row.batches {
				out, err := readmitter.Readmit(batch)
				if err != nil {
					t.Fatalf("batch %d: %v", b, err)
				}
				for i, a := range out {
					if !errors.Is(a.Err, row.want) {
						t.Errorf("batch %d, record %d: %v; want %v", b, i, a.Err, row.want)
					}
				}
				sub.settle(out)
			}
			switch {
			case row.none && ranges != 0:
				t.Errorf("%d ranges; want none", ranges)
			case !row.none && (ranges == 0 || ranges > maxRanges):
				t.Errorf("%d ranges; want between 1 and %d", ranges, maxRanges)
			case !row.none && one >= 0 && ranges != one:
				t.Errorf("%d ranges for %d batches; the flood in 1 batch made %d", ranges, len(row.batches), one)
			}
			if one < 0 {
				one = ranges
			}
		})
	}
}

func TestAReadmitterRefusesAnOwnerRecord(t *testing.T) {
	sub := newRdStore(nil, nil)
	out, err := NewReadmitter(revGrants(), sub.seq(), hostNow).Readmit([]Stored{rdOwner(t, nil, rdCI(t, 1, "t").ID)})
	if !errors.Is(err, ErrInvalid) || out != nil {
		t.Errorf("Readmit = %v, %v; want no verdicts and %v", out, err, ErrInvalid)
	}
}
