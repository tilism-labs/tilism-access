package bundle

import (
	"errors"
	"slices"
	"testing"
)

func originalsCurrent() Grants { return carryChange().NextKeys }

func TestCarriedOriginalsFindsARecordByOneSharedEntryInTheCarriedRecordsScopeOrTheTenant(t *testing.T) {
	shared, other, third := routineSerial(1), routineSerial(2), routineSerial(3)
	withOf := shared
	withOf.Of = Ref{Record: otherID, Index: 0}
	carried := carryRev("owner", "server:s1", 9, shared, third)
	inScope := carryStored(t, carryRev("owner", "server:s1", 1, other, withOf), 1)
	atTenant := carryStored(t, carryRev("narrowing", "tenant", 2, Target{CA: testKey(5), Serial: 1, NotAfter: 2_000_000_000}, shared), 6)
	elsewhere := carryStored(t, carryRev("owner", "server:s2", 3, shared), 1)
	unrelated := carryStored(t, carryRev("owner", "server:s1", 4, other), 1)
	got, err := CarriedOriginals(carried, []Stored{inScope, atTenant, elsewhere, unrelated}, originalsCurrent(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{inScope.ID, atTenant.ID}; !slices.Equal(got, sorted(want)) {
		t.Errorf("the originals are %v; want the record of the scope that shares 1 entry, and the tenant's, and neither of the others", got)
	}
}

func sorted(ids []string) []string {
	slices.Sort(ids)
	return ids
}

func TestCarriedOriginalsLeavesOutARecordThatACurrentKeySigned(t *testing.T) {
	carried := carryRev("owner", "tenant", 9, routineSerial(1))
	dropped := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	reissued := carryStored(t, carryRev("owner", "tenant", 2, routineSerial(1)), 1, 2)
	got, err := CarriedOriginals(carried, []Stored{dropped, reissued}, originalsCurrent(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{dropped.ID}; !slices.Equal(got, want) {
		t.Errorf("the originals are %v; want only the record that no current key signed", got)
	}
}

func TestCarriedOriginalsLeavesOutARecordThatHoldsARetire(t *testing.T) {
	carried := carryRev("owner", "tenant", 9, routineSerial(1))
	holder := carryStored(t, retiring(carryRev("owner", "tenant", 1, routineSerial(1)), otherID), 1)
	got, err := CarriedOriginals(carried, []Stored{holder}, originalsCurrent(), 1)
	if err != nil || len(got) != 0 {
		t.Errorf("CarriedOriginals = %v, %v; want none, since a record that holds a retire can't be retired", got, err)
	}
}

func TestCarriedOriginalsRefusesMoreRecordsThanTheServersStore(t *testing.T) {
	if _, err := CarriedOriginals(carryRev("owner", "tenant", 9, routineSerial(1)), make([]Stored, serverRecords+1), originalsCurrent(), 1); !errors.Is(err, ErrLimit) {
		t.Errorf("CarriedOriginals = %v; want ErrLimit, read before any record", err)
	}
}

func TestCarriedOriginalsRefusesARecordThatDoesNotLoad(t *testing.T) {
	torn := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	torn.Load = func() ([]byte, error) { return []byte("{}"), nil }
	if _, err := CarriedOriginals(carryRev("owner", "tenant", 9, routineSerial(1)), []Stored{torn}, originalsCurrent(), 1); !errors.Is(err, ErrUnloadable) {
		t.Errorf("CarriedOriginals = %v; want ErrUnloadable, since an original left out stays in force on a host", err)
	}
}
