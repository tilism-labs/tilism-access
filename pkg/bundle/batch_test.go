package bundle

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func candOf(t testing.TB, rev Revocation, signers ...int) cand {
	t.Helper()
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return cand{rev: rev, id: RecordID(raw), keys: pubs(signers...)}
}

func oneAtATime(t testing.TB, held []Record, in []cand) map[string]error {
	t.Helper()
	g := revGrants()
	order := slices.Clone(in)
	slices.SortFunc(order, func(a, b cand) int { return compareIDs(a.id, b.id) })
	got := map[string]error{}
	for _, c := range order {
		rec, err := admitFrom(newScope(g), sliceSource{g, held}, c.rev, c.id, c.keys, hostNow)
		got[c.id] = err
		if err == nil {
			held = append(held, rec)
		}
	}
	return got
}

func held(role string, n, start int, notAfter int64) Record {
	items, ca := make([]item, n), pub(5)
	for i := range items {
		items[i] = item{kind: tSerial, ca: ca, serial: uint64(start + i), notAfter: notAfter, need: 1} //nolint:gosec // both are not negative
	}
	return Record{id: RecordID(fmt.Appendf(nil, "%s %d", role, start)), rev: record(role), signers: 1, items: items}
}

func compareIDs(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func TestAdmitBatchAgreesWithAdmittingOneAtATimeInIDOrder(t *testing.T) {
	const long = 2_000_000_000
	g := revGrants()
	agent := func(ts uint64, n int) cand {
		targets := make([]Target, n)
		for i := range targets {
			targets[i] = Target{CA: testKey(5), ID: "agent-m"}
		}
		rev := record("agent", targets...)
		rev.TS = ts
		return candOf(t, rev, 3)
	}
	room := held("agent", capAgent, 1, long)
	retire := func() cand {
		rev := record("owner")
		rev.Retire = NewList(room.id)
		return candOf(t, rev, 1)
	}()
	around := func(owner cand) (before, after cand) {
		for ts := uint64(1); before.id == "" || after.id == ""; ts++ {
			if c := agent(ts, 1); c.id < owner.id && before.id == "" {
				before = c
			} else if c.id > owner.id && after.id == "" {
				after = c
			}
		}
		return before, after
	}
	beforeRetire, afterRetire := around(retire)
	var big, small cand
	for ts := uint64(1); big.id == "" || small.id == "" || big.id > small.id; ts++ {
		big, small = agent(ts, 3), agent(ts+100, 2)
	}
	for _, row := range []struct {
		name string
		held []Record
		in   []cand
		want map[string]bool
	}{
		{"3 candidates for 2 places", []Record{held("agent", capAgent-2, 1, long)}, []cand{agent(1, 1), agent(2, 1), agent(3, 1)}, nil},
		{"a refused candidate, before one that fits", []Record{held("agent", capAgent-2, 1, long)}, []cand{big, small},
			map[string]bool{big.id: false, small.id: true}},
		{"a candidate whose ID is before an owner retire that frees the places", []Record{room}, []cand{beforeRetire, retire},
			map[string]bool{beforeRetire.id: false, retire.id: true}},
		{"a candidate whose ID is after an owner retire that frees the places", []Record{room}, []cand{afterRetire, retire},
			map[string]bool{afterRetire.id: true, retire.id: true}},
	} {
		t.Run(row.name, func(t *testing.T) {
			want := oneAtATime(t, row.held, row.in)
			admitted := 0
			backwards := slices.Clone(row.in)
			slices.Reverse(backwards)
			for _, order := range [][]cand{row.in, backwards} {
				out, err := admitBatch(newScope(g), sliceSource{g, row.held}, nil, order, hostNow)
				if err != nil {
					t.Fatalf("admitBatch: %v", err)
				}
				admitted = 0
				for i, c := range order {
					if (out[i].Err == nil) != (want[c.id] == nil) || errors.Is(out[i].Err, ErrCap) != errors.Is(want[c.id], ErrCap) {
						t.Errorf("candidate %.14s: batch says %v; 1 at a time says %v", c.id, out[i].Err, want[c.id])
					}
					if out[i].Err == nil {
						admitted++
					}
				}
			}
			if row.want == nil && admitted != 2 {
				t.Errorf("%d of 3 admitted; want the 2 that the room holds", admitted)
			}
			for id, ok := range row.want {
				if got := want[id] == nil; got != ok {
					t.Errorf("candidate %.14s admitted = %v; want %v, which is what the row is built on", id, got, ok)
				}
			}
		})
	}
}

func TestAdmitBatchKeepsTheBestCopyOfARepeatedID(t *testing.T) {
	g := revGrants()
	rev := record("owner", Target{CA: testKey(1), Serial: 1})
	alone, quorum := candOf(t, rev, 1), candOf(t, rev, 1, 2)
	routine := record("owner", Target{CA: testKey(5), Serial: 2})
	first, second := candOf(t, routine, 1), candOf(t, routine, 2)
	other := candOf(t, record("owner", Target{CA: testKey(5), Serial: 3}), 1)
	nobody := candOf(t, rev, 9)
	for _, row := range []struct {
		name string
		in   []cand
		want int
		err  bool
	}{
		{"a copy with the quorum after 1 without", []cand{alone, quorum}, 1, false},
		{"a copy with the quorum before 1 without", []cand{quorum, alone}, 0, false},
		{"2 copies with 1 signature each, which tie", []cand{first, second}, 0, false},
		{"the same, in the other order", []cand{second, first}, 0, false},
		{"a copy in the middle of other records", []cand{other, first, other, second}, 1, false},
		{"a copy without the quorum that the entry needs is kept with its verdict", []cand{alone, alone}, 0, false},
		{"a copy that no admin key signed is refused", []cand{nobody, nobody}, 0, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			out, err := admitBatch(newScope(g), sliceSource{g, nil}, nil, row.in, hostNow)
			if err != nil {
				t.Fatalf("admitBatch: %v", err)
			}
			for i, c := range row.in {
				if c.id != row.in[row.want].id {
					continue
				}
				if out[i].Copy != row.want || (out[i].Err != nil) != row.err {
					t.Errorf("input %d: copy %d, err %v; want copy %d, error %v", i, out[i].Copy, out[i].Err, row.want, row.err)
				}
				if out[i].Err == nil && out[i].Record.Refused() != (c.id == alone.id && len(row.in[row.want].keys) < 2) {
					t.Errorf("input %d: kept with verdict %v; a record of %d signatures for an entry that needs 2 is kept with it", i, out[i].Record.Refused(), len(row.in[row.want].keys))
				}
				if out[i].Err == nil && out[i].Record.Signers() != len(row.in[row.want].keys) {
					t.Errorf("input %d: kept a record of %d signers; want %d", i, out[i].Record.Signers(), len(row.in[row.want].keys))
				}
			}
		})
	}
}

const ciPerRecord = capDelegate / 2

func ciRoom(t testing.TB, n int) []Stored {
	t.Helper()
	out := []Stored{}
	for first := 0; first < n; first += ciPerRecord {
		var add []Target
		for i := first; i < min(first+ciPerRecord, n); i++ {
			add = append(add, Target{CA: testKey(8), ID: "x" + strconv.Itoa(i)})
		}
		out = append(out, stored(t, record("delegated:ci", add...), 8))
	}
	return out
}

func TestAdmitFromReadsACopyOfAHeldRecord(t *testing.T) {
	v := testVerifier(t)
	g := revGrants()
	room := ciRoom(t, capDelegate)
	heldRev := func(s Stored) Revocation {
		raw, _ := s.Load()
		rev, _, err := readRecord(s.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	rev := heldRev(room[0])
	raw := revocationBytes(t, rev)
	bySignatures := func(nums ...int) Parsed { return signedBy(t, v, NamespaceRevokeDelegated, raw, nums...) }
	refused := slices.Clone(room)
	refused[0].Refused = true
	for _, row := range []struct {
		name    string
		held    []Stored
		batch   []Parsed
		wantErr error
		held1   bool
	}{
		{"a copy with more signatures than the held one, in a full room", room, []Parsed{bySignatures(8, 9)}, nil, false},
		{"a copy with the signatures of the held one", room, []Parsed{bySignatures(8)}, nil, true},
		{"a copy with fewer signatures than the held one", func() []Stored { s := slices.Clone(room); s[0].Signers = pubs(8, 9); return s }(),
			[]Parsed{bySignatures(8)}, nil, true},
		{"a copy that is no better than a held copy that the host refused", refused, []Parsed{bySignatures(8)}, ErrHeldRefused, true},
		{"a copy that is better than a held copy that the host refused", refused, []Parsed{bySignatures(8, 9)}, nil, false},
		{"the same record twice, in a full room", room, []Parsed{bySignatures(8, 9), bySignatures(8)}, nil, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			out, err := AdmitFrom(g, seq(row.held...), row.batch, hostNow, nil)
			if err != nil {
				t.Fatalf("AdmitFrom: %v", err)
			}
			a := out[0]
			if !errors.Is(a.Err, row.wantErr) || a.Held != row.held1 {
				t.Errorf("verdict %v, held %v; want %v, held %v", a.Err, a.Held, row.wantErr, row.held1)
			}
			if !a.Held && a.Err == nil && a.Record.ID() != room[0].ID {
				t.Errorf("admitted record %s; want %s", a.Record.ID(), room[0].ID)
			}
			if len(out) == 2 && (out[1].Copy != 0 || out[1].Err != nil) {
				t.Errorf("the worse copy: copy %d, err %v; want the verdict of copy 0", out[1].Copy, out[1].Err)
			}
		})
	}
	t.Run("a candidate that a better copy of a held record does not make room for", func(t *testing.T) {
		var y Parsed
		for ts, found := uint64(1), false; !found; ts++ {
			yRev := record("delegated:ci", Target{CA: testKey(8), ID: "y"})
			yRev.TS = ts
			if yRaw := revocationBytes(t, yRev); RecordID(yRaw) < room[0].ID {
				y, found = signedBy(t, v, NamespaceRevokeDelegated, yRaw, 8), true
			}
		}
		out, err := AdmitFrom(g, seq(room...), []Parsed{bySignatures(8, 9), y}, hostNow, nil)
		if err != nil || out[0].Err != nil || !errors.Is(out[1].Err, ErrCap) {
			t.Errorf("AdmitFrom = %+v, %v; want x admitted and y over the cap", out, err)
		}
	})
	t.Run("a candidate that a better copy of a held record that the host refused does not make room for", func(t *testing.T) {
		var y Parsed
		for ts, found := uint64(1), false; !found; ts++ {
			yRev := record("delegated:ci", Target{CA: testKey(8), ID: "y"})
			yRev.TS = ts
			if yRaw := revocationBytes(t, yRev); RecordID(yRaw) < room[0].ID {
				y, found = signedBy(t, v, NamespaceRevokeDelegated, yRaw, 8), true
			}
		}
		out, err := AdmitFrom(g, seq(refused...), []Parsed{bySignatures(8, 9), y}, hostNow, nil)
		if err != nil || !errors.Is(out[0].Err, ErrCap) || out[1].Err != nil {
			t.Errorf("AdmitFrom = %+v, %v; want y admitted first and x over the cap, as 1 at a time", out, err)
		}
	})
	for _, row := range []struct {
		name  string
		spoil func(st *Stored)
	}{
		{"an equal copy of a held record that does not load replaces it", func(st *Stored) {
			st.Load = func() ([]byte, error) { return nil, errors.New("gone") }
		}},
		{"a copy with 1 signer of the role is not held back by an inert copy that a key of the role signed", func(st *Stored) {
			st.Namespace = NamespaceRevokeNarrowing
			st.Refused = true
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			held := slices.Clone(room)
			row.spoil(&held[0])
			out, err := AdmitFrom(g, seq(held...), []Parsed{bySignatures(8)}, hostNow, nil)
			if err != nil || out[0].Err != nil || out[0].Held {
				t.Errorf("AdmitFrom = %+v, %v; want the parsed copy admitted and not held", out, err)
			}
		})
	}
	t.Run("a better copy of a held record in a room that is past its cap takes the held copy's verdict", func(t *testing.T) {
		over := ciRoom(t, capDelegate+1)
		out, err := AdmitFrom(g, seq(over...), []Parsed{bySignatures(8, 9)}, hostNow, nil)
		if err != nil || out[0].Err != nil || out[0].Held {
			t.Errorf("AdmitFrom = %+v, %v; want the better copy admitted", out, err)
		}
	})
	t.Run("a better copy of an active record whose entry the document no longer allows takes the held copy's verdict", func(t *testing.T) {
		rotated := revGrants()
		for i := range rotated.Delegations.Len() {
			if e := rotated.Delegations.At(i); e.Name == "ci" {
				e.Value.Keys = NewList(testKey(9), testKey(10))
				rotated.Delegations = put(rotated.Delegations, "ci", e.Value)
				break
			}
		}
		out, err := AdmitFrom(rotated, seq(room[0]), []Parsed{bySignatures(8, 9)}, hostNow, nil)
		if err != nil || out[0].Err != nil || out[0].Held || out[0].Record.Refused() {
			t.Errorf("AdmitFrom = %+v, %v; want the better copy kept active", out, err)
		}
	})
	t.Run("a record that is not a revocation record, between others", func(t *testing.T) {
		grants := signedBy(t, v, NamespaceGrants, []byte(grantsDoc()), 1)
		out, err := AdmitFrom(g, seq(), []Parsed{grants, bySignatures(8)}, hostNow, nil)
		if err != nil || !errors.Is(out[0].Err, ErrInvalid) || out[1].Err != nil || out[1].Copy != 1 {
			t.Errorf("AdmitFrom = %+v, %v; want ErrInvalid for input 0 and an admitted input 1", out, err)
		}
	})
}

func TestAnActiveRecordKeepsRevokingWhenALaterDocumentDropsItsSigner(t *testing.T) {
	v := testVerifier(t)
	lines := func(r Revoked) []ThingLine {
		var out []ThingLine
		for th := range r.Things() {
			out = append(out, th.Line())
		}
		return out
	}
	for _, row := range []struct {
		name    string
		rev     Revocation
		signers []int
		drop    func(*Grants)
	}{
		{"an owner record whose admin key left", record("owner", Target{CA: testKey(5), Serial: 1}), []int{1},
			func(g *Grants) { g.AdminKeys = NewList(testKey(2), testKey(20)) }},
		{"an agent record whose read key left", record("agent", Target{Key: testKey(4)}), []int{3},
			func(g *Grants) { g.ReadKeys = NewList(testKey(14)) }},
		{"a narrowing record whose narrowing key was rotated", record("narrowing", Target{CA: testKey(5), ID: "x"}), []int{6},
			func(g *Grants) { g.NarrowingKey = testKey(13) }},
		{"a delegated record that 1 of the 2 keys of its quorum left", record("delegated:ci", Target{CA: testKey(8), ID: "x"}), []int{8, 9},
			func(g *Grants) {
				for i := range g.Delegations.Len() {
					if e := g.Delegations.At(i); e.Name == "ci" {
						e.Value.Keys = NewList(testKey(9), testKey(10))
						g.Delegations = put(g.Delegations, "ci", e.Value)
						return
					}
				}
				t.Fatal("revGrants has no delegation ci")
			}},
	} {
		t.Run(row.name, func(t *testing.T) {
			before := revGrants()
			p := signedBy(t, v, namespaceOf(row.rev.Role), revocationBytes(t, row.rev), row.signers...)
			out, err := AdmitFrom(before, seq(), []Parsed{p}, hostNow, nil)
			if err != nil || out[0].Err != nil || out[0].Record.Refused() {
				t.Fatalf("AdmitFrom under the first document = %+v, %v; want the record active", out, err)
			}
			want := lines(Revoke(before, []Record{out[0].Record}, hostNow))
			if len(want) == 0 {
				t.Fatal("the record revokes nothing under the first document")
			}
			after := revGrants()
			row.drop(&after)
			st := stored(t, row.rev, row.signers...)
			fromStore, err := RevokeFrom(after, seq(st), hostNow)
			if err != nil {
				t.Fatalf("RevokeFrom: %v", err)
			}
			for name, got := range map[string]Revoked{"RevokeFrom": fromStore, "Revoke": Revoke(after, []Record{out[0].Record}, hostNow)} {
				if !slices.Equal(lines(got), want) || len(got.Skipped()) != 0 {
					t.Errorf("%s under the later document revokes %v and skips %v; want %v and nothing skipped", name, lines(got), got.Skipped(), want)
				}
			}
		})
	}
}

func TestCheckTenantRecordJudgesByThePolicyKeysAndRefusesARecordForAServer(t *testing.T) {
	v := testVerifier(t)
	wide := func(r Revocation) Revocation { r.Scope = scopeTenant; return r }
	otherTenant := wide(record("owner", Target{Key: testKey(3)}))
	otherTenant.Tenant = tenantB
	oneServer := record("owner", Target{CA: testKey(5), Serial: 1})
	for _, row := range []struct {
		name      string
		namespace string
		rev       Revocation
		signers   []int
		policy    error
		host      error
	}{
		{"a key that the policy holds and the host's head lacks", NamespaceRevokeOwner, wide(record("owner", Target{CA: testKey(5), Serial: 1})), []int{14}, nil, ErrQuorum},
		{"a record for 1 server, which the policy does not judge", NamespaceRevokeOwner, oneServer, []int{1}, ErrScope, nil},
		{"a record of another tenant", NamespaceRevokeOwner, otherTenant, []int{1}, ErrScope, ErrScope},
		{"an entry that the role may not revoke", NamespaceRevokeNarrowing, wide(record("narrowing", Target{CA: testKey(8), ID: "x"})), []int{6}, ErrScope, ErrScope},
		{"a record that no key of its role signed", NamespaceRevokeOwner, wide(record("owner", Target{CA: testKey(5), Serial: 1})), []int{6}, ErrQuorum, ErrQuorum},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := signedBy(t, v, row.namespace, revocationBytes(t, row.rev), row.signers...)
			policy := revGrants()
			policy.Server = ""
			policy.AdminKeys = NewList(testKey(1), testKey(2), testKey(14))
			if _, err := CheckTenantRecord(policy, p); !errors.Is(err, row.policy) {
				t.Errorf("CheckTenantRecord = %v; want %v", err, row.policy)
			}
			out, err := AdmitFrom(revGrants(), seq(), []Parsed{p}, hostNow, nil)
			if err != nil || !errors.Is(out[0].Err, row.host) {
				t.Errorf("AdmitFrom = %v, %v; want %v", out[0].Err, err, row.host)
			}
		})
	}
}

func TestStoredRecordCheckerJudgesEachCopyAsAloneWhateverCameBefore(t *testing.T) {
	rows := []struct {
		name string
		st   Stored
		want error
	}{
		{"an owner record that an admin key signed", stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1), nil},
		{"an agent record that the read key signed", stored(t, record("agent", Target{Key: testKey(4)}), 3), nil},
		{"a delegated record inside its delegation", stored(t, record("delegated:dev", Target{CA: testKey(11), Serial: 1}), 11), nil},
		{"a delegated record outside its delegation", stored(t, record("delegated:dev", Target{CA: testKey(5), Serial: 1}), 11), ErrScope},
		{"an agent record that no read key signed", stored(t, record("agent", Target{Key: testKey(4)}), 1), ErrQuorum},
	}
	judge := StoredRecordChecker(revGrants())
	check := func(order string, i int) {
		if _, err := judge(rows[i].st); !errors.Is(err, rows[i].want) {
			t.Errorf("%s, %s: judge = %v; want %v", order, rows[i].name, err, rows[i].want)
		}
	}
	for i := range rows {
		check("in table order", i)
	}
	for i := len(rows) - 1; i >= 0; i-- {
		check("in reverse order", i)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range rows {
				check("from 4 goroutines", i)
			}
		})
	}
	wg.Wait()
}

func BenchmarkStoredRecordChecker(b *testing.B) {
	g := revGrants()
	agents := make([]Entry[Agent], 200)
	for i := range agents {
		agents[i] = Entry[Agent]{Name: "agent-" + strconv.Itoa(i), Value: Agent{Keys: NewList(testKey(100 + i))}}
	}
	g.Agents = ents(agents...)
	delegations := make([]Entry[Delegation], 20)
	for i := range delegations {
		delegations[i] = Entry[Delegation]{Name: "d" + strconv.Itoa(i), Value: Delegation{
			Keys: NewList(testKey(400 + i)), Quorum: 1, Expires: 4_000_000_000,
			Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("cert")},
		}}
	}
	g.Delegations = ents(delegations...)
	copies := make([]Stored, 1000)
	for i := range copies {
		d := i % len(delegations)
		copies[i] = stored(b, record("delegated:d"+strconv.Itoa(d), Target{CA: testKey(5), Serial: uint64(i) + 1}), 400+d)
	}
	if _, err := CheckStoredRecord(g, copies[0]); !errors.Is(err, ErrScope) {
		b.Fatalf("CheckStoredRecord = %v; want ErrScope for a copy outside its delegation", err)
	}
	b.Run("per-copy", func(b *testing.B) {
		for b.Loop() {
			for _, st := range copies {
				_, _ = CheckStoredRecord(g, st)
			}
		}
	})
	b.Run("1-judge", func(b *testing.B) {
		for b.Loop() {
			judge := StoredRecordChecker(g)
			for _, st := range copies {
				_, _ = judge(st)
			}
		}
	})
}
