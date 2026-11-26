package bundle

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func pairOf(scope string, add ...Target) Revocation {
	r := carryRev("owner", scope, carryTS, add...)
	r.Add = NewList(add...)
	return r
}

func listedInput(t *testing.T) (CarryInput, Stored) {
	t.Helper()
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1), routineSerial(2)), 1)
	return carryInput([]Stored{rec}, both("s1"), both("s2")), rec
}

func TestCheckCarryRefusesAPairWithAnEntryThatNoListedRecordHolds(t *testing.T) {
	in, _ := listedInput(t)
	err := CheckCarry(in, []Revocation{pairOf("tenant", routineSerial(1), routineSerial(99))})
	if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "add[1]") {
		t.Errorf("CheckCarry = %v; want ErrInvalid naming add[1]", err)
	}
}

func TestCheckCarryRefusesAPairThatHoldsAddAndRetire(t *testing.T) {
	in, rec := listedInput(t)
	both := retiring(pairOf("tenant", routineSerial(1)), rec.ID)
	if err := CheckCarry(in, []Revocation{both}); err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "add and retire") {
		t.Errorf("CheckCarry = %v; want ErrInvalid for add and retire", err)
	}
}

func TestCheckCarryRefusesAPairWhenAThresholdIsAbove1(t *testing.T) {
	for _, row := range []struct {
		name       string
		head, next uint64
	}{
		{"head's threshold is 2", 2, 0},
		{"next's threshold is 2", 0, 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			in, _ := listedInput(t)
			in = withThresholds(in, row.head, row.next)
			if err := CheckCarry(in, []Revocation{pairOf("tenant", routineSerial(1))}); err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "admin_threshold") {
				t.Errorf("CheckCarry = %v; want ErrInvalid for the threshold", err)
			}
		})
	}
}

func TestCheckCarryRefusesATenantPairWhenABaseIsMissing(t *testing.T) {
	in, _ := listedInput(t)
	in.Servers[0].Head = nil
	if err := CheckCarry(in, []Revocation{pairOf("tenant", routineSerial(1))}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a tenant pair: CheckCarry = %v; want ErrInvalid", err)
	}
	if err := CheckCarry(in, []Revocation{pairOf("server:s2", routineSerial(1))}); err != nil {
		t.Errorf("a pair for s2, which is judged: CheckCarry = %v; want nil", err)
	}
}

func TestCheckCarryRefusesAPairWithAnOf(t *testing.T) {
	in, _ := listedInput(t)
	withOf := routineSerial(1)
	withOf.Of = Ref{Record: otherID, Index: 0}
	if err := CheckCarry(in, []Revocation{pairOf("tenant", withOf)}); !errors.Is(err, ErrInvalid) {
		t.Errorf("CheckCarry = %v; want ErrInvalid", err)
	}
}

func TestCheckCarryRefusesAPairOrARequestThatBreaksARuleOfChecks1To4(t *testing.T) {
	other := pairOf("tenant", routineSerial(1))
	other.Tenant = tenantB
	narrowing := pairOf("tenant", routineSerial(1))
	narrowing.Role = "narrowing"
	serverScoped := carryStored(t, carryRev("owner", "server:s1", 1, routineSerial(1)), 1)
	for _, row := range []struct {
		name string
		edit func(*CarryInput, *[]Revocation)
		want error
	}{
		{"a pair of another tenant", func(_ *CarryInput, p *[]Revocation) { *p = []Revocation{other} }, ErrScope},
		{"a pair of another role", func(_ *CarryInput, p *[]Revocation) { *p = []Revocation{narrowing} }, ErrInvalid},
		{"a tenant pair for an item of a record of 1 server's scope", func(in *CarryInput, _ *[]Revocation) {
			in.Records = []Stored{serverScoped}
		}, ErrInvalid},
		{"a pair for a server that no listed record is carried on", func(_ *CarryInput, p *[]Revocation) {
			*p = []Revocation{pairOf("server:s9", routineSerial(1))}
		}, ErrInvalid},
		{"an entry that is no listed record and that no listed retire names", func(in *CarryInput, _ *[]Revocation) {
			in.Records = append(in.Records, carryStored(t, carryRev("owner", "tenant", 2, routineSerial(3)), 2))
		}, ErrInvalid},
		{"a change that drops no key", func(in *CarryInput, _ *[]Revocation) { in.Change.Dropped = nil }, ErrInvalid},
		{"a listed record that does not load", func(in *CarryInput, _ *[]Revocation) {
			in.Records[0].Load = func() ([]byte, error) { return []byte("{}"), nil }
		}, ErrUnloadable},
	} {
		t.Run(row.name, func(t *testing.T) {
			in, _ := listedInput(t)
			pairs := []Revocation{pairOf("tenant", routineSerial(1))}
			row.edit(&in, &pairs)
			if err := CheckCarry(in, pairs); !errors.Is(err, row.want) {
				t.Errorf("CheckCarry = %v; want %v", err, row.want)
			}
		})
	}
}

func TestCheckCarryBoundsThePairsByTheServersOfTheRequest(t *testing.T) {
	in, _ := listedInput(t)
	for _, row := range []struct {
		name  string
		pairs int
		limit bool
	}{
		{"1 server's total is within 2 servers' room", serverRecords + 1, false},
		{"the total of 2 servers is passed", 2*serverRecords + 1, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			err := CheckCarry(in, make([]Revocation, row.pairs))
			if got := errors.Is(err, ErrLimit); got != row.limit {
				t.Errorf("CheckCarry for %d pairs = %v; ErrLimit is %t and want %t", row.pairs, err, got, row.limit)
			}
		})
	}
}

func TestCheckCarryAcceptsTheToolsPairsWhenTheHelperLacksTheOwnersRetireOfAListedRecord(t *testing.T) {
	r := carryStored(t, carryRev("narrowing", "tenant", 1, Target{CA: testKey(5), Principal: "ops@s1"}, narrowingSerial(2)), 6)
	q := carryStored(t, retiring(carryRev("owner", "server:s1", 2), r.ID), 2)
	toolIn := carryInput([]Stored{r, q}, both("s1"), both("s2"))
	helperIn := carryInput([]Stored{r}, both("s1"), both("s2"))
	plan := mustPlan(t, toolIn)
	pairs := mustPack(t, plan, func(id string, retire bool, i int) bool { return plan.Find(id).Entries[i].Carried }, noneTaken)
	if want := serverNames("server:s2"); !slices.Equal(scopesOf(pairs), want) {
		t.Fatalf("PackCarry built the scopes %v; want %v", scopesOf(pairs), want)
	}
	if err := CheckCarry(helperIn, pairs); err != nil {
		t.Errorf("CheckCarry for the helper's input = %v; want nil for the tool's pairs", err)
	}
}

func TestCheckCarryAcceptsWhatPackCarryBuilt(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	q := carryStored(t, retiring(carryRev("owner", "server:s1", 2), r.ID), 1)
	r3 := carryStored(t, carryRev("owner", "tenant", 3, routineSerial(3)), 1)
	in := carryInput([]Stored{r, q, r3}, both("s1"), both("s2"))
	plan := mustPlan(t, in)
	carried := func(id string, retire bool, i int) bool {
		d := plan.Find(id)
		if retire {
			return d.Retires[i].Carried
		}
		return d.Entries[i].Carried
	}
	pairs := mustPack(t, plan, carried, noneTaken)
	if want := serverNames("tenant", "server:s1", "server:s2"); !slices.Equal(scopesOf(pairs), want) {
		t.Fatalf("PackCarry built the scopes %v; want %v", scopesOf(pairs), want)
	}
	if err := CheckCarry(in, pairs); err != nil {
		t.Errorf("CheckCarry = %v; want nil for what PackCarry built", err)
	}
}
