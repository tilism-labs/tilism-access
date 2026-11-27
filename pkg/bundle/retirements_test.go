package bundle

import (
	"errors"
	"reflect"
	"testing"
)

func TestRetirementsFromNamesTheRetiresThatActOnEachTarget(t *testing.T) {
	retires := func(ts uint64, signers []int, ids ...string) Stored {
		rev := Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: ts, Retire: NewList(ids...)}
		return stored(t, rev, signers...)
	}
	untrusted := stored(t, record("agent", Target{Key: testKey(4)}), 30)
	byAdmin := retires(1, []int{1}, untrusted.ID)
	quorumEntry := stored(t, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	byOne, byBoth := retires(2, []int{1}, quorumEntry.ID), retires(3, []int{1, 2}, quorumEntry.ID)
	owner := stored(t, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	unsupported := stored(t, Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 4,
		Add: NewList(Target{CA: testKey(1), Serial: 8}), Retire: NewList(owner.ID)}, 1)
	twice := retires(5, []int{1}, owner.ID, owner.ID)
	for _, row := range []struct {
		name string
		recs []Stored
		want []Retirement
	}{
		{"a target that no key of its role signed", []Stored{untrusted, byAdmin}, []Retirement{{untrusted.ID, []string{byAdmin.ID}}}},
		{"a target that 2 retires name, of which 1 lacks its price", []Stored{quorumEntry, byOne, byBoth},
			[]Retirement{{quorumEntry.ID, []string{byBoth.ID}}}},
		{"a retire by a record that its signatures do not support", []Stored{owner, unsupported}, []Retirement{}},
		{"a retire that names its target twice", []Stored{owner, twice}, []Retirement{{owner.ID, []string{twice.ID}}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, order := range [][]Stored{row.recs, reversed(row.recs)} {
				got, err := RetirementsFrom(revGrants(), seq(order...))
				if err != nil || !reflect.DeepEqual(got, row.want) {
					t.Errorf("RetirementsFrom = %v, %v; want %v", got, err, row.want)
				}
			}
		})
	}
	t.Run("a store that repeats an ID", func(t *testing.T) {
		if _, err := RetirementsFrom(revGrants(), seq(untrusted, byAdmin, untrusted)); !errors.Is(err, ErrDuplicateID) {
			t.Errorf("RetirementsFrom = %v; want %v", err, ErrDuplicateID)
		}
	})
}
