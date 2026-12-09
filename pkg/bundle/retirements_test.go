package bundle

import (
	"errors"
	"iter"
	"reflect"
	"slices"
	"strings"
	"testing"
)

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

type retireFixtures struct {
	owner                                   Stored
	byKey1, byKey2                          Stored
	twice                                   Stored
	quorumEntry, quorumByOne, quorumByBoth  Stored
	untrusted, byAdmin                      Stored
	unsupported                             Stored
	spent, quarantined, unparsable, bySpent Stored
	byNoAdmin                               Stored
}

func newRetireFixtures(t *testing.T) retireFixtures {
	t.Helper()
	retires := func(ts uint64, signers []int, ids ...string) Stored {
		rev := Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: ts, Retire: NewList(ids...)}
		return stored(t, rev, signers...)
	}
	f := retireFixtures{
		owner:       stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1),
		quorumEntry: stored(t, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2),
		untrusted:   stored(t, record("agent", Target{Key: testKey(4)}), 30),
	}
	f.byKey1, f.byKey2 = retires(1, []int{1}, f.owner.ID), retires(2, []int{2}, f.owner.ID)
	f.twice = retires(3, []int{1}, f.owner.ID, f.owner.ID)
	f.quorumByOne, f.quorumByBoth = retires(4, []int{1}, f.quorumEntry.ID), retires(5, []int{1, 2}, f.quorumEntry.ID)
	f.byAdmin = retires(6, []int{1}, f.untrusted.ID)
	f.unsupported = stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 7,
		Add: NewList(Target{CA: testKey(1), Serial: 8}), Retire: NewList(f.owner.ID)}, 1)
	const week = 7 * 24 * 3600
	f.spent = stored(t, record("narrowing", Target{CA: testKey(5), Serial: 9, NotAfter: hostNow.Unix() - week - 1}), 6)
	f.quarantined = stored(t, record("owner", Target{CA: testKey(5), Serial: 10}), 1)
	f.quarantined.Load = func() ([]byte, error) { return nil, errors.New("disk") }
	garbage := []byte(`{"not":"a record"}`)
	f.unparsable = Stored{ID: RecordID(garbage), Namespace: NamespaceRevokeOwner, Signers: pubs(1), Load: func() ([]byte, error) { return garbage, nil }}
	f.bySpent = retires(8, []int{1}, f.spent.ID)
	f.byNoAdmin = retires(9, []int{30}, f.owner.ID)
	return f
}

type retirementRow struct {
	name string
	recs []Stored
	want []Retirement
}

func retirementRows(f retireFixtures) []retirementRow {
	byOwner := []Retirement{{f.owner.ID, []string{f.byKey1.ID}}}
	byQuorum := []Retirement{{f.quorumEntry.ID, []string{f.quorumByBoth.ID}}}
	both := []Retirement{byOwner[0], byQuorum[0]}
	slices.SortFunc(both, func(a, b Retirement) int { return strings.Compare(a.Target, b.Target) })
	return []retirementRow{
		{"a target that 1 retire acts on", []Stored{f.owner, f.byKey1}, byOwner},
		{"a target that 2 retires act on", []Stored{f.owner, f.byKey1, f.byKey2},
			[]Retirement{{f.owner.ID, slices.Sorted(slices.Values([]string{f.byKey1.ID, f.byKey2.ID}))}}},
		{"a target whose only retire lacks the signatures it needs", []Stored{f.quorumEntry, f.quorumByOne}, nil},
		{"a target that a retire without its price and a retire with it name", []Stored{f.quorumEntry, f.quorumByOne, f.quorumByBoth}, byQuorum},
		{"a target that no key of its role signed", []Stored{f.untrusted, f.byAdmin}, []Retirement{{f.untrusted.ID, []string{f.byAdmin.ID}}}},
		{"a spent target", []Stored{f.spent, f.bySpent}, []Retirement{{f.spent.ID, []string{f.bySpent.ID}}}},
		{"2 targets, listed in ascending order of ID", []Stored{f.owner, f.byKey1, f.quorumEntry, f.quorumByBoth}, both},
		{"a retire by a record that its signatures do not support", []Stored{f.owner, f.unsupported}, nil},
		{"a retire that no admin key signed", []Stored{f.owner, f.byNoAdmin}, nil},
		{"a retire that names its target twice", []Stored{f.owner, f.twice}, []Retirement{{f.owner.ID, []string{f.twice.ID}}}},
	}
}

func sameRetirements(a, b []Retirement) bool {
	return slices.EqualFunc(a, b, func(x, y Retirement) bool { return x.Target == y.Target && slices.Equal(x.By, y.By) })
}

func TestRetirementsFromNamesTheRetiresThatActOnEachTarget(t *testing.T) {
	f := newRetireFixtures(t)
	for _, row := range retirementRows(f) {
		t.Run(row.name, func(t *testing.T) {
			for _, order := range [][]Stored{row.recs, reversed(row.recs)} {
				got, err := RetirementsFrom(revGrants(), seq(order...))
				if err != nil || !sameRetirements(got, row.want) {
					t.Errorf("RetirementsFrom = %v, %v; want %v", got, err, row.want)
				}
			}
		})
	}
	t.Run("a store that repeats an ID", func(t *testing.T) {
		if _, err := RetirementsFrom(revGrants(), seq(f.untrusted, f.byAdmin, f.untrusted)); !errors.Is(err, ErrDuplicateID) {
			t.Errorf("RetirementsFrom = %v; want %v", err, ErrDuplicateID)
		}
	})
}

func TestDigestWithRetirementsOfNamesTheRetiresThatActOnEachRetiredTarget(t *testing.T) {
	f := newRetireFixtures(t)
	for _, row := range retirementRows(f) {
		t.Run(row.name, func(t *testing.T) {
			for _, order := range [][]Stored{row.recs, reversed(row.recs)} {
				set, got, _, err := DigestWithRetirementsOf(revGrants(), seq(order...), hostNow)
				if err != nil {
					t.Fatalf("DigestWithRetirementsOf: %v", err)
				}
				if !sameRetirements(got, row.want) {
					t.Errorf("retirements = %v; want %v", got, row.want)
				}
				var targets []string
				for _, r := range got {
					targets = append(targets, r.Target)
				}
				for id := range set.Retired() {
					if !slices.Contains(targets, id) {
						t.Errorf("Retired holds %s and no retirement names it; want every record of Retired a target", id)
					}
				}
				if plain, err := DigestOf(revGrants(), seq(order...), hostNow); err != nil || !reflect.DeepEqual(plain, set) {
					t.Errorf("DigestOf = %+v, %v; want the set %+v", plain, err, set)
				}
			}
		})
	}
}

func TestDigestWithRetirementsOfGivesTheSetOfDigestOfWithEveryKindOfLeftOutRecord(t *testing.T) {
	f := newRetireFixtures(t)
	unsigned := f.byKey1
	unsigned.Signers = pubs(30)
	recs := []Stored{f.owner, f.byKey1, unsigned, f.spent, f.quarantined, f.unparsable, f.untrusted, f.untrusted}
	for _, order := range [][]Stored{recs, reversed(recs)} {
		set, _, _, err := DigestWithRetirementsOf(revGrants(), seq(order...), hostNow)
		if err != nil {
			t.Fatalf("DigestWithRetirementsOf: %v", err)
		}
		for name, got := range map[string]iter.Seq[string]{"retired": set.Retired(), "spent": set.Spent(), "quarantined": set.Quarantined(), "unparsable": set.Unparsable()} {
			if len(slices.Collect(got)) == 0 {
				t.Errorf("the store has a %s record and the set lists none, so the comparison below proves nothing about it", name)
			}
		}
		if plain, err := DigestOf(revGrants(), seq(order...), hostNow); err != nil || !reflect.DeepEqual(plain, set) {
			t.Errorf("DigestOf = %+v, %v; want the set %+v", plain, err, set)
		}
	}
}

func TestDigestWithRetirementsOfReadsTheStoreAsOftenAsDigestOf(t *testing.T) {
	f := newRetireFixtures(t)
	recs := []Stored{f.owner, f.byKey1, f.byKey2, f.quorumEntry, f.quorumByBoth, f.untrusted, f.byAdmin, f.spent, f.bySpent}
	var plain, withRetirements int
	if _, err := DigestOf(revGrants(), countedSeq(recs, &plain), hostNow); err != nil {
		t.Fatalf("DigestOf: %v", err)
	}
	if _, _, _, err := DigestWithRetirementsOf(revGrants(), countedSeq(recs, &withRetirements), hostNow); err != nil {
		t.Fatalf("DigestWithRetirementsOf: %v", err)
	}
	if withRetirements != plain || plain > 3 {
		t.Errorf("DigestWithRetirementsOf read the store %d times and DigestOf %d; want the same, at most 3", withRetirements, plain)
	}
}

func TestDigestWithRetirementsOfFailsWhenTheStoreFailsInTheLastRead(t *testing.T) {
	f := newRetireFixtures(t)
	recs := []Stored{f.owner, f.byKey1}
	var reads int
	if _, _, _, err := DigestWithRetirementsOf(revGrants(), countedSeq(recs, &reads), hostNow); err != nil {
		t.Fatalf("DigestWithRetirementsOf: %v", err)
	}
	set, rets, holders, err := DigestWithRetirementsOf(revGrants(), failingInRead(recs, reads, errors.New("disk")), hostNow)
	if err == nil || !strings.Contains(err.Error(), "disk") {
		t.Fatalf("DigestWithRetirementsOf of a store that fails in its read %d = %v; want its error", reads, err)
	}
	if set.Len() != 0 || len(rets) != 0 || len(holders) != 0 {
		t.Errorf("a failed read gave %d records, %d retirements and %d retire holders; want none", set.Len(), len(rets), len(holders))
	}
}

func TestDigestWithRetirementsOfListsTheRecordsOfTheSetThatHoldARetire(t *testing.T) {
	f := newRetireFixtures(t)
	recs := []Stored{f.owner, f.byKey1, f.quorumEntry, f.quorumByOne, f.unsupported, f.byNoAdmin, f.untrusted}
	want := slices.Sorted(slices.Values([]string{f.byKey1.ID, f.quorumByOne.ID, f.unsupported.ID}))
	for _, order := range [][]Stored{recs, reversed(recs)} {
		_, _, got, err := DigestWithRetirementsOf(revGrants(), seq(order...), hostNow)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("retire holders = %v, %v; want %v", got, err, want)
		}
	}
}

func failingInRead(recs []Stored, n int, err error) iter.Seq2[Stored, error] {
	reads := 0
	return func(yield func(Stored, error) bool) {
		if reads++; reads == n {
			yield(Stored{}, err)
			return
		}
		seq(recs...)(yield)
	}
}

// The walk is built by hand because no store makes its 2 rules disagree. The test goes through [walk.retirements], so
// that dropping its call to [checkTargets] fails it.
func TestRetirementsRefusesTargetsThatAreNotTheRetiredRecords(t *testing.T) {
	f := newRetireFixtures(t)
	owner, quorum := idKey(f.owner.ID), idKey(f.quorumEntry.ID)
	acting := []actingRetire{{target: f.owner.ID, by: f.byKey1.ID}, {target: f.owner.ID, by: f.byKey2.ID}}
	for _, row := range []struct {
		name    string
		retired [][32]byte
		wantErr bool
	}{
		{"the targets are the retired records", [][32]byte{owner}, false},
		{"a retired record that no retire acts on", [][32]byte{owner, quorum}, true},
		{"a retire that acts on a record that was not retired", [][32]byte{quorum}, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			rets, err := (&walk{acting: acting}).retirements(row.retired)
			if (err != nil) != row.wantErr || (err != nil && !errors.Is(err, ErrInvalid)) {
				t.Errorf("retirements = %v, %v; want an error that wraps ErrInvalid: %v", rets, err, row.wantErr)
			}
			if row.wantErr && rets != nil {
				t.Errorf("retirements = %v with its error; want none", rets)
			}
		})
	}
}

func TestRetireNeedPricesARetireAsTheWalkDoes(t *testing.T) {
	atOne := revGrants()
	atOne.AdminThreshold = 1
	for _, row := range []struct {
		name  string
		g     Grants
		rev   Revocation
		price int
		cut   bool
		admin []bool
	}{
		{"a routine entry", revGrants(), record("agent", Target{Key: testKey(4)}), 1, false, []bool{false}},
		{"an entry under an admin CA beside a routine one", revGrants(), record("owner", Target{Key: testKey(4)}, Target{CA: testKey(1), Serial: 7}), 2, false, []bool{false, true}},
		{"the cut of an admin key at a threshold of 1", atOne, record("owner", Target{Key: testKey(1)}), 1, true, []bool{true}},
	} {
		t.Run(row.name, func(t *testing.T) {
			price, cut, admin, err := RetireNeed(row.g, row.rev)
			if err != nil || price != row.price || cut != row.cut || !slices.Equal(admin, row.admin) {
				t.Errorf("RetireNeed = %d, cut %v, admin %v, %v; want %d, cut %v, admin %v", price, cut, admin, err, row.price, row.cut, row.admin)
			}
		})
	}
}
