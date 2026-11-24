package bundle

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const carryTS = 1_700_000_000

func carriedOn(servers ...string) Verdict { return Verdict{Carried: true, CarryOn: servers} }

func entryOf(t Target, v Verdict) EntryVerdict {
	return EntryVerdict{Verdict: v, Target: t, Counts: true}
}

func keepEverything(string, bool, int) bool { return true }

func noneTaken(string) bool { return false }

func mustPack(t *testing.T, plan Plan, keep func(string, bool, int) bool, taken func(string) bool) []Revocation {
	t.Helper()
	got, err := PackCarry(tenantA, plan, keep, carryTS, taken)
	if err != nil {
		t.Fatalf("PackCarry: %v", err)
	}
	return got
}

func scopesOf(recs []Revocation) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.Scope
	}
	return out
}

func retireID(i int) string { return fmt.Sprintf("sha256:%064x", i) }

func TestPackCarryNeverPutsAnEntryAndARetireInOneRecord(t *testing.T) {
	d := DroppedRecord{
		ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1"),
		Entries: []EntryVerdict{entryOf(routineSerial(1), carriedOn("s1")), entryOf(routineSerial(2), carriedOn("s1"))},
		Retires: []RetireVerdict{{Verdict: carriedOn("s1"), Target: retireID(1), Served: true}},
	}
	got := mustPack(t, Plan{Records: []DroppedRecord{d}}, keepEverything, noneTaken)
	if len(got) != 2 || got[0].Add.Len() != 2 || got[0].Retire.Len() != 0 || got[1].Add.Len() != 0 || got[1].Retire.Len() != 1 {
		t.Errorf("the records are %+v; want 1 record of the 2 entries and then 1 record of the retire", got)
	}
}

func TestPackCarryZeroesOf(t *testing.T) {
	withOf := routineSerial(1)
	withOf.Of = Ref{Record: otherID, Index: 3}
	d := DroppedRecord{ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1"), Entries: []EntryVerdict{entryOf(withOf, carriedOn("s1"))}}
	got := mustPack(t, Plan{Records: []DroppedRecord{d}}, keepEverything, noneTaken)
	if len(got) != 1 || got[0].Add.Len() != 1 || got[0].Add.At(0) != routineSerial(1) {
		t.Errorf("the record is %+v; want the entry with every field but of", got)
	}
}

func TestPackCarryGroupsByScopeTenantFirstThenServersInByteOrder(t *testing.T) {
	a, b, c := routineSerial(1), routineSerial(2), routineSerial(3)
	plan := Plan{Records: []DroppedRecord{
		{ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1", "s2", "s3"), Entries: []EntryVerdict{
			entryOf(a, carriedOn("s1", "s2", "s3")), entryOf(b, carriedOn("s2", "s3"))}},
		{ID: otherID + "0", Role: "owner", Scope: "server:s1", Judged: serverNames("s1"), Entries: []EntryVerdict{entryOf(c, carriedOn("s1"))}},
	}}
	got := mustPack(t, plan, keepEverything, noneTaken)
	if want := serverNames("tenant", "server:s1", "server:s2", "server:s3"); !slices.Equal(scopesOf(got), want) {
		t.Fatalf("the scopes are %v; want %v", scopesOf(got), want)
	}
	if got[0].Add.At(0) != a || got[1].Add.At(0) != c || got[2].Add.At(0) != b || got[3].Add.At(0) != b {
		t.Errorf("the entries are %+v; want a for the tenant, c for s1, and b for s2 and s3", got)
	}

	dropC := func(id string, _ bool, i int) bool { return id != otherID+"0" }
	if got := mustPack(t, plan, dropC, noneTaken); !slices.Equal(scopesOf(got), serverNames("tenant", "server:s2", "server:s3")) {
		t.Errorf("with c dropped the scopes are %v; want the tenant and s2 and s3", scopesOf(got))
	}
	if got := mustPack(t, plan, func(string, bool, int) bool { return false }, noneTaken); len(got) != 0 {
		t.Errorf("with everything dropped PackCarry built %d records; want none", len(got))
	}
}

func TestPackCarryMovesTSPastAListedRecordsID(t *testing.T) {
	d := DroppedRecord{ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1"), Entries: []EntryVerdict{entryOf(routineSerial(1), carriedOn("s1"))}}
	plan := Plan{Records: []DroppedRecord{d}}
	first := mustPack(t, plan, keepEverything, noneTaken)
	_, raw, err := NewWriterDraft(KindRevokeOwner, first[0])
	if err != nil {
		t.Fatal(err)
	}
	listed := RecordID(raw)

	got := mustPack(t, plan, keepEverything, func(id string) bool { return id == listed })
	if len(got) != 1 || got[0].TS != carryTS+1 {
		t.Errorf("the record has ts %d; want %d, past the listed record's ID", got[0].TS, carryTS+1)
	}
	if _, err := PackCarry(tenantA, plan, keepEverything, carryTS, func(string) bool { return true }); !errors.Is(err, ErrInvalid) {
		t.Errorf("PackCarry with every ID taken = %v; want ErrInvalid after %d moves", err, maxTSMoves)
	}
}

func TestPackCarryRefusesAnItemThatThePlanDoesNotCarry(t *testing.T) {
	d := DroppedRecord{ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1"), Entries: []EntryVerdict{
		entryOf(routineSerial(1), Verdict{Reason: ReasonDidNotAct, ReasonServer: "s1"})}, Retires: []RetireVerdict{{Target: retireID(1)}}}
	for _, row := range []struct {
		name string
		keep func(string, bool, int) bool
		ts   uint64
		take func(string) bool
	}{
		{"an entry that the owner keeps and the plan does not carry", func(_ string, retire bool, _ int) bool { return !retire }, carryTS, noneTaken},
		{"a retire that the owner keeps and the plan does not carry", func(_ string, retire bool, _ int) bool { return retire }, carryTS, noneTaken},
		{"a call with no choice of the owner", nil, carryTS, noneTaken},
		{"a call with no IDs that it may not take", keepEverything, carryTS, nil},
		{"a call with a timestamp of 0", func(string, bool, int) bool { return false }, 0, noneTaken},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := PackCarry(tenantA, Plan{Records: []DroppedRecord{d}}, row.keep, row.ts, row.take)
			if !errors.Is(err, ErrInvalid) || got != nil {
				t.Errorf("PackCarry = %d records, %v; want ErrInvalid and none", len(got), err)
			}
		})
	}
}

func ownerRecordSize(t *testing.T, add []Target, retire []string) int {
	t.Helper()
	return len(revocationBytes(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: carryTS, Add: NewList(add...), Retire: NewList(retire...)}))
}

func retiresFit(t *testing.T, limit int) int {
	t.Helper()
	var ids []string
	for ownerRecordSize(t, nil, append(slices.Clone(ids), retireID(len(ids)))) <= limit {
		ids = append(ids, retireID(len(ids)))
	}
	return len(ids)
}

func entriesAtTheCap(t *testing.T, limit int) []Target {
	t.Helper()
	var es []Target
	for ownerRecordSize(t, append(slices.Clone(es), packEntry(len(es))), nil) <= limit {
		es = append(es, packEntry(len(es)))
	}
	es[len(es)-1].ID += strings.Repeat("x", limit-ownerRecordSize(t, es, nil))
	return append(es, packEntry(len(es)))
}

func TestPackCarryFillsEachRecordToTheByteCap(t *testing.T) {
	limit := limitsFor(KindRevokeOwner).MaxBytes
	perRecord := retiresFit(t, limit)
	retires := func(n int) []RetireVerdict {
		out := make([]RetireVerdict, n)
		for i := range out {
			out[i] = RetireVerdict{Verdict: carriedOn("s1"), Target: retireID(i), Served: true}
		}
		return out
	}
	entries := func(es []Target) []EntryVerdict {
		out := make([]EntryVerdict, len(es))
		for i, e := range es {
			out[i] = entryOf(e, carriedOn("s1"))
		}
		return out
	}
	for _, row := range []struct {
		name    string
		entries []Target
		retires int
		records int
		first   int
	}{
		{"entries that fit 1 record", packEntries(3), 0, 1, 3},
		{"entries whose first record ends at the cap to the byte", entriesAtTheCap(t, limit), 0, 2, len(entriesAtTheCap(t, limit)) - 1},
		{"retires that fill 1 record exactly", nil, perRecord, 1, perRecord},
		{"retires that pass the cap by 1", nil, perRecord + 1, 2, perRecord},
		{"retires past 880, long before the 1,000 that a record may hold", nil, 2*perRecord + 1, 3, perRecord},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := DroppedRecord{ID: otherID, Role: "owner", Scope: "tenant", Judged: serverNames("s1"), Entries: entries(row.entries), Retires: retires(row.retires)}
			got := mustPack(t, Plan{Records: []DroppedRecord{d}}, keepEverything, noneTaken)
			if len(got) != row.records {
				t.Fatalf("%d records; want %d", len(got), row.records)
			}
			for i, r := range got {
				if size := len(revocationBytes(t, r)); size > limit {
					t.Errorf("record %d is %d bytes, over the %d cap", i, size, limit)
				}
			}
			if n := got[0].Add.Len() + got[0].Retire.Len(); n != row.first {
				t.Errorf("the first record holds %d items; want %d", n, row.first)
			}
		})
	}
	if perRecord >= maxRecordEntries {
		t.Errorf("%d retires fit a record, so the byte cap does not bind before the cap of %d entries", perRecord, maxRecordEntries)
	}
}
