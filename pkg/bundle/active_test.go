package bundle

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/names"
)

type yielded struct {
	entry ActiveEntry
	err   error
}

func runActiveEntries(g Grants, recs []Stored) []yielded {
	var out []yielded
	for e, err := range ActiveEntriesAdmitted(g, seq(recs...), hostNow) {
		out = append(out, yielded{e, err})
	}
	return out
}

func activeValues(t *testing.T, got []yielded) []ActiveEntry {
	t.Helper()
	var out []ActiveEntry
	for _, y := range got {
		if y.err != nil {
			t.Fatalf("ActiveEntriesAdmitted yielded %v", y.err)
		}
		out = append(out, y.entry)
	}
	return out
}

func activeAt(rec Stored, i uint64, tg Target) ActiveEntry {
	return ActiveEntry{Record: rec.ID, Index: i, Target: tg, Origin: Ref{rec.ID, i}}
}

func activeSorted(es ...ActiveEntry) []ActiveEntry {
	slices.SortFunc(es, func(a, b ActiveEntry) int {
		return cmp.Or(cmp.Compare(a.Record, b.Record), cmp.Compare(a.Index, b.Index))
	})
	return es
}

func TestActiveEntriesAdmittedYieldsWhatIsInForceWhereItWasFirstAdded(t *testing.T) {
	const week = 7 * 24 * 3600
	g := revGrants()
	serial := func(n uint64) Target { return Target{CA: testKey(5), Serial: n} }
	expiring := func(n uint64, notAfter int64) Target { return Target{CA: testKey(5), Serial: n, NotAfter: notAfter} }
	owner := func(add ...Target) Stored { return stored(t, record("owner", add...), 1) }
	ownerClear := func(rev Revocation) Stored {
		rev.Tenant, rev.Role, rev.Scope, rev.TS = tenantA, "owner", "server:s2", 1
		return stored(t, rev, 1)
	}

	routine := owner(serial(1), serial(2), serial(3))
	cleared := ownerClear(Revocation{Clear: NewList(Ref{routine.ID, 1})})

	retired := owner(serial(4))
	retire := ownerClear(Revocation{Retire: NewList(retired.ID)})

	aged := stored(t, record("narrowing", expiring(5, hostNow.Unix()-week-1), expiring(6, hostNow.Unix()-week), expiring(7, 2_000_000_000)), 6)

	original := owner(expiring(8, 2_000_000_000))
	copyTarget := Target{CA: testKey(5), Serial: 8, NotAfter: 2_000_000_000, Of: Ref{original.ID, 0}}
	consolidated := stored(t, record("narrowing", copyTarget), 6)

	outside := stored(t, record("delegated:ci", Target{CA: testKey(5), ID: "bot2"}), 8)
	inside := Target{CA: testKey(8), ID: "bot3"}
	within := stored(t, record("delegated:ci", inside), 8)

	signed := stored(t, record("narrowing", expiring(9, 2_000_000_000)), 6)
	rotated := revGrants()
	rotated.NarrowingKey = testKey(13)

	for _, row := range []struct {
		name string
		g    Grants
		recs []Stored
		want []ActiveEntry
	}{
		{"a record signed only by a rotated narrowing key gives nothing under the document that names the new key", rotated,
			[]Stored{signed, original}, []ActiveEntry{activeAt(original, 0, expiring(8, 2_000_000_000))}},
		{"an entry that a clear names is yielded, since a clear ends nothing", g, []Stored{routine, cleared},
			activeSorted(activeAt(routine, 0, serial(1)), activeAt(routine, 1, serial(2)), activeAt(routine, 2, serial(3)))},
		{"an entry more than 7 days past its not_after is not yielded, and one just inside the week is", g, []Stored{aged},
			activeSorted(activeAt(aged, 1, expiring(6, hostNow.Unix()-week)), activeAt(aged, 2, expiring(7, 2_000_000_000)))},
		{"the entries of a retired record are not yielded", g, []Stored{retired, retire}, nil},
		{"an original names itself and a consolidated entry names its `of`", g, []Stored{original, consolidated},
			activeSorted(activeAt(original, 0, expiring(8, 2_000_000_000)), ActiveEntry{consolidated.ID, 0, copyTarget, copyTarget.Of})},
		{"a delegate's entry outside its delegation is not yielded, and one inside it is", g, []Stored{outside, within},
			[]ActiveEntry{activeAt(within, 0, inside)}},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, order := range [][]Stored{row.recs, reversed(row.recs)} {
				if got := activeValues(t, runActiveEntries(row.g, order)); !slices.Equal(got, row.want) {
					t.Errorf("ActiveEntriesAdmitted = %+v; want %+v", got, row.want)
				}
			}
		})
	}
}

func TestActiveEntriesAdmittedStopsOnARecordThatDoesNotLoad(t *testing.T) {
	good := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	lying := good
	lying.Load = func() ([]byte, error) { return []byte(`{}`), nil }
	fadingBytes, reads := good.Load, 0
	fading := good
	fading.Load = func() ([]byte, error) {
		if reads++; reads > 1 {
			return nil, errors.New("disk")
		}
		return fadingBytes()
	}
	other := stored(t, record("owner", Target{CA: testKey(5), Serial: 2}), 1)
	for name, broken := range map[string]Stored{
		"bytes that do not hash to the ID": lying, "bytes that cannot be read a second time": fading,
	} {
		t.Run(name, func(t *testing.T) {
			got := runActiveEntries(revGrants(), []Stored{other, broken})
			if len(got) != 1 || !errors.Is(got[0].err, ErrUnloadable) {
				t.Errorf("ActiveEntriesAdmitted = %+v; want the 1 error ErrUnloadable", got)
			}
		})
	}
	t.Run("a store that cannot be listed", func(t *testing.T) {
		store := func(yield func(Stored, error) bool) {
			if yield(other, nil) {
				yield(Stored{}, errors.New("disk"))
			}
		}
		var got []yielded
		for e, err := range ActiveEntriesAdmitted(revGrants(), store, hostNow) {
			got = append(got, yielded{e, err})
		}
		if len(got) != 1 || got[0].err == nil {
			t.Errorf("ActiveEntriesAdmitted = %+v; want the 1 error of the store", got)
		}
	})
}

func TestActiveEntriesAdmittedAgreesWithRevokeFromAdmitted(t *testing.T) {
	g := revGrants()
	routine := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}, Target{CA: testKey(5), Serial: 2}), 1)
	clearOne := stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Clear: NewList(Ref{routine.ID, 0})}, 1)
	admin := stored(t, record("owner", Target{CA: testKey(1), Serial: 7}, Target{CA: testKey(5), Serial: 51}), 1)
	outside := stored(t, record("delegated:ci", Target{CA: testKey(5), ID: "bot2"}), 8)
	within := stored(t, record("delegated:ci", Target{CA: testKey(8), ID: "bot3"}), 8)
	agent := stored(t, record("agent", Target{CA: testKey(5), ID: "agent-m"}), 3)
	recs := []Stored{routine, clearOne, admin, outside, within, agent}

	revoked, err := RevokeFromAdmitted(g, seq(recs...), hostNow)
	if err != nil {
		t.Fatalf("RevokeFromAdmitted: %v", err)
	}
	if len(revoked.Skipped()) != 1 {
		t.Fatalf("Skipped = %+v; want the admin entry alone, or the row proves nothing about skipped entries", revoked.Skipped())
	}
	named := func(ca string, serial uint64, id string) string {
		return ca + "/" + strconv.FormatUint(serial, 10) + "/" + id
	}
	want := map[string]bool{}
	for _, s := range revoked.Serials() {
		want[named(string(s.CA.Marshal()), s.Serial, "")] = true
	}
	for _, s := range revoked.IDs() {
		want[named(string(s.CA.Marshal()), 0, s.ID)] = true
	}
	skipped := map[Ref]bool{}
	for _, s := range revoked.Skipped() {
		skipped[Ref{s.Record, uint64(s.Index)}] = true //nolint:gosec // an index is not negative
	}
	got, seen := map[string]bool{}, map[Ref]bool{}
	for _, e := range activeValues(t, runActiveEntries(g, recs)) {
		seen[Ref{e.Record, e.Index}] = true
		if skipped[Ref{e.Record, e.Index}] {
			continue
		}
		ca, err := names.KeyLine(e.Target.CA)
		if err != nil {
			t.Fatalf("an entry's CA: %v", err)
		}
		got[named(string(ca.Marshal()), e.Target.Serial, e.Target.ID)] = true
	}
	if len(got) != len(want) {
		t.Errorf("the entries give %d certificate targets and RevokeFromAdmitted %d", len(got), len(want))
	}
	for k := range want {
		if !got[k] {
			t.Errorf("RevokeFromAdmitted revokes a target that no entry is yielded for")
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("an entry is yielded for a target that RevokeFromAdmitted does not revoke")
		}
	}
	for s := range skipped {
		if !seen[s] {
			t.Errorf("the skipped entry %+v is not yielded", s)
		}
	}
}
