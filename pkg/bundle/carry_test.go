package bundle

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func carryDoc(server string, admins []int, narrowing int, edit ...func(*Grants)) *Grants {
	g := baseGrants()
	g.Server = server
	g.AdminKeys, g.AdminThreshold, g.NarrowingKey = NewList(testKey(admins[0]), testKey(admins[1])), 1, testKey(narrowing)
	g.Accounts = ents(
		Entry[Account]{Name: "deploy", Value: Account{RoutinePrincipals: NewList("deploy@" + server)}},
		Entry[Account]{Name: "ops", Value: Account{AdminPrincipals: NewList("ops@" + server)}},
	)
	for _, e := range edit {
		e(&g)
	}
	return &g
}

func headDoc(server string) *Grants { return carryDoc(server, []int{1, 2}, 6) }
func nextDoc(server string, edit ...func(*Grants)) *Grants {
	return carryDoc(server, []int{2, 10}, 16, edit...)
}

func projection(g *Grants) Grants {
	p := *g
	p.Server, p.Accounts = "", Entries[Account]{}
	return p
}

func carryChange() CarryChange {
	return CarryChange{
		Tenant:   tenantA,
		Dropped:  []DroppedKey{{Role: "owner", Key: pub(1)}, {Role: "narrowing", Key: pub(6)}},
		HeadKeys: projection(headDoc("s1")), NextKeys: projection(nextDoc("s1")),
	}
}

func both(name string) CarryServer {
	return CarryServer{Name: name, InHead: true, InNext: true, Head: headDoc(name), Next: nextDoc(name)}
}

func carryInput(recs []Stored, servers ...CarryServer) CarryInput {
	return CarryInput{Change: carryChange(), Records: recs, Servers: servers}
}

func withThresholds(in CarryInput, head, next uint64) CarryInput {
	if head != 0 {
		in.Change.HeadKeys.AdminThreshold = head
		for _, s := range in.Servers {
			if s.Head != nil {
				s.Head.AdminThreshold = head
			}
		}
	}
	if next != 0 {
		in.Change.NextKeys.AdminThreshold = next
		for _, s := range in.Servers {
			if s.Next != nil {
				s.Next.AdminThreshold = next
			}
		}
	}
	return in
}

func carryRev(role, scope string, ts uint64, add ...Target) Revocation {
	return Revocation{Tenant: tenantA, Role: role, Scope: scope, TS: ts, Add: NewList(add...)}
}

func retiring(rev Revocation, ids ...string) Revocation {
	rev.Retire = NewList(ids...)
	return rev
}

func carryStored(t testing.TB, rev Revocation, signers ...int) Stored {
	t.Helper()
	raw := revocationBytes(t, rev)
	namespaces := map[string]string{"owner": NamespaceRevokeOwner, "narrowing": NamespaceRevokeNarrowing, "agent": NamespaceRevokeAgent}
	return Stored{ID: RecordID(raw), Namespace: namespaces[rev.Role], Signers: pubs(signers...), Load: func() ([]byte, error) { return raw, nil }}
}

func routineSerial(n uint64) Target { return Target{CA: testKey(5), Serial: n} }

func narrowingSerial(n uint64) Target {
	return Target{CA: testKey(5), Serial: n, NotAfter: 2_000_000_000}
}

var otherID = "sha256:" + strings.Repeat("ab", 32)

func mustPlan(t *testing.T, in CarryInput) Plan {
	t.Helper()
	p, err := PlanCarry(in)
	if err != nil {
		t.Fatalf("PlanCarry: %v", err)
	}
	return p
}

func listedRecord(t *testing.T, p Plan, id string) DroppedRecord {
	t.Helper()
	d := p.Find(id)
	if d == nil {
		t.Fatalf("the plan lists no record %s; it lists %d", id, len(p.Records))
	}
	return *d
}

func serverNames(servers ...string) []string { return servers }

func TestPlanCarryListsNoRecordThatAKeptKeyOfItsRoleAlsoSigned(t *testing.T) {
	dropOnly := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	keptToo := carryStored(t, carryRev("owner", "tenant", 2, routineSerial(2)), 1, 2)
	got := mustPlan(t, carryInput([]Stored{dropOnly, keptToo}, both("s1"), both("s2")))
	if len(got.Records) != 1 || got.Records[0].ID != dropOnly.ID || got.Records[0].Case != CaseNoSigner {
		t.Errorf("the plan lists %d records; want only the record that the dropped key alone signed, in case 1", len(got.Records))
	}
}

func TestPlanCarryNamesCase2ForAnOwnerRecordBelowNextsThresholdAndLapsesEachItemWhereItsRecordFallsShort(t *testing.T) {
	target := carryStored(t, carryRev("owner", "tenant", 1, Target{CA: testKey(5), Principal: "ops@s2"}), 2)
	rec := carryStored(t, retiring(carryRev("owner", "tenant", 2, Target{CA: testKey(5), Principal: "ops@s1"}), target.ID), 1, 2)
	s4 := both("s4")
	s4.Next = nextDoc("s4", func(g *Grants) { g.RoutineCA = testKey(12) })
	got := mustPlan(t, withThresholds(carryInput([]Stored{target, rec}, both("s1"), both("s2"), both("s3"), s4), 0, 2))
	d := listedRecord(t, got, rec.ID)
	if d.Case != CaseBelowNeed {
		t.Errorf("the record is in case %d; want case 2, since 1 key of next signed it and its entry needs 2", d.Case)
	}
	for _, row := range []struct {
		name  string
		v     Verdict
		lapse []string
	}{
		{"the entry", d.Entries[0].Verdict, serverNames("s1")},
		{"the retire", d.Retires[0].Verdict, serverNames("s1", "s2", "s4")},
	} {
		if !slices.Equal(row.v.ActedOn, serverNames("s1", "s2", "s3", "s4")) || !slices.Equal(row.v.LapsesOn, row.lapse) {
			t.Errorf("%s acted on %v and lapses on %v; want it acted on s1 to s4 and lapsing on %v only", row.name, row.v.ActedOn, row.v.LapsesOn, row.lapse)
		}
	}
}

func TestPlanCarrySaysAnItemLapsesSomewhereWhenItsCaseEndsItOnAnyJudgedServer(t *testing.T) {
	below := carryStored(t, carryRev("owner", "tenant", 1, Target{CA: testKey(5), Principal: "ops@s2"}, routineSerial(1)), 1, 2)
	noSigner := carryStored(t, carryRev("owner", "tenant", 2, routineSerial(2)), 1)
	target := carryStored(t, carryRev("owner", "server:s1", 3, Target{CA: testKey(5), Principal: "ops@s2"}), 2)
	retirer := carryStored(t, retiring(carryRev("owner", "tenant", 4, routineSerial(4)), target.ID), 1, 2)
	newServer := CarryServer{Name: "s2", InNext: true, Next: nextDoc("s2")}
	got := mustPlan(t, withThresholds(carryInput([]Stored{below, noSigner, target, retirer}, both("s1"), newServer), 0, 2))
	d2, d1, d3 := listedRecord(t, got, below.ID), listedRecord(t, got, noSigner.ID), listedRecord(t, got, retirer.ID)
	if d2.Case != CaseBelowNeed || d1.Case != CaseNoSigner || d3.Case != CaseBelowNeed {
		t.Fatalf("the records are in cases %d, %d and %d; want 2, 1 and 2", d2.Case, d1.Case, d3.Case)
	}
	for _, row := range []struct {
		name      string
		v         Verdict
		lapsesOn  []string
		somewhere bool
	}{
		{"a case 2 entry that lapses only where it did not act", d2.Entries[0].Verdict, nil, true},
		{"a case 2 entry that lapses nowhere", d2.Entries[1].Verdict, nil, false},
		{"a case 1 entry", d1.Entries[0].Verdict, serverNames("s1"), true},
		{"a case 2 retire that lapses only on a judged server its target does not apply to", d3.Retires[0].Verdict, nil, true},
	} {
		if !slices.Equal(row.v.ActedOn, serverNames("s1")) || !slices.Equal(row.v.LapsesOn, row.lapsesOn) || row.v.LapsesSomewhere != row.somewhere {
			t.Errorf("%s acted on %v, lapses on %v and lapses somewhere: %v; want it acted on s1, lapsing on %v and somewhere: %v",
				row.name, row.v.ActedOn, row.v.LapsesOn, row.v.LapsesSomewhere, row.lapsesOn, row.somewhere)
		}
	}
}

func TestPlanCarryListsNoRecordThatIsSpentByTheClock(t *testing.T) {
	spent := carryStored(t, carryRev("owner", "tenant", 1, Target{CA: testKey(5), Serial: 1, NotAfter: 1_000}), 1)
	in := carryInput([]Stored{spent}, both("s1"))
	if got := mustPlan(t, in); len(got.Records) != 1 {
		t.Fatalf("with no clock the plan lists %d records; want the record that no clock spends", len(got.Records))
	}
	in.Clock = time.Unix(2_000_000_000, 0)
	if got := mustPlan(t, in); len(got.Records) != 0 {
		t.Errorf("with a clock far past the entry's expiry the plan lists %d records; want none", len(got.Records))
	}
}

func TestPlanCarryDoesNotCarryAnEntryThatTheClockCountsOut(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, Target{CA: testKey(5), Serial: 1, NotAfter: 1_000}, routineSerial(2)), 1)
	in := carryInput([]Stored{rec}, both("s1"))
	in.Clock = time.Unix(2_000_000_000, 0)
	d := listedRecord(t, mustPlan(t, in), rec.ID)
	if e := d.Entries[0]; e.Counts || e.Carried || e.Reason != ReasonExpired || len(e.ActedOn) != 0 {
		t.Errorf("the expired entry's verdict is %+v; want it uncounted, not carried and judged nowhere", e)
	}
	if e := d.Entries[1]; !e.Counts || !e.Carried {
		t.Errorf("the entry with no expiry has the verdict %+v; want it counted and carried", e)
	}
}

func TestPlanCarrySkipsARecordOnTheServerWhereAnActingRetireEndedIt(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	q := carryStored(t, retiring(carryRev("owner", "server:s1", 2), r.ID), 1)
	got := mustPlan(t, carryInput([]Stored{r, q}, both("s1"), both("s2")))
	d := listedRecord(t, got, r.ID)
	e := d.Entries[0]
	if !slices.Equal(d.Judged, serverNames("s1", "s2")) || len(d.Skipped) != 1 || d.Skipped[0] != (Skip{Server: "s1"}) {
		t.Errorf("the record is judged on %v and skipped %v; want s1 and s2 judged and s1 skipped", d.Judged, d.Skipped)
	}
	if !e.Carried || !slices.Equal(e.CarryOn, serverNames("s2")) || d.CoversScope(e.CarryOn) {
		t.Errorf("the entry is carried %v on %v; want it carried on s2 only, which is not the tenant's scope", e.Carried, e.CarryOn)
	}
	if rt := listedRecord(t, got, q.ID).Retires[0]; !rt.Carried || !slices.Equal(rt.ActedOn, serverNames("s1")) || !slices.Equal(rt.LapsesOn, rt.ActedOn) {
		t.Errorf("the retire's verdict is %+v; want it acted on s1, carried, and lapsing on s1 if the owner drops it", rt)
	}
}

func TestPlanCarryListsNoRecordThatARetireEndedOnEveryJudgedServer(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	q := carryStored(t, retiring(carryRev("owner", "tenant", 2), r.ID), 2)
	got := mustPlan(t, carryInput([]Stored{r, q}, both("s1"), both("s2")))
	if got.Find(r.ID) != nil {
		t.Errorf("the plan lists the record that a retire of both servers ended; want it left out")
	}
}

func TestPlanCarryCarriesNothingWhenEitherThresholdIsAbove1(t *testing.T) {
	target := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(9)), 2)
	rec := carryStored(t, retiring(carryRev("owner", "tenant", 2, routineSerial(1)), target.ID), 1)
	for _, row := range []struct {
		name       string
		head, next uint64
	}{
		{"head's threshold is 2", 2, 0},
		{"next's threshold is 2", 0, 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := listedRecord(t, mustPlan(t, withThresholds(carryInput([]Stored{target, rec}, both("s1")), row.head, row.next)), rec.ID)
			for _, v := range []Verdict{d.Entries[0].Verdict, d.Retires[0].Verdict} {
				if v.Carried || v.Reason != ReasonThreshold || !slices.Equal(v.LapsesOn, serverNames("s1")) {
					t.Errorf("an item has the verdict %+v; want it not carried, for the threshold, and lapsing on s1, where it acted", v)
				}
			}
		})
	}
}

func TestPlanCarryDoesNotCarryANarrowingEntryUnderACAThatIsNotRoutine(t *testing.T) {
	// A host that refuses a record for 1 entry would refuse all of it, but the carry judges entry by entry, so the
	// second entry still acts.
	rec := carryStored(t, carryRev("narrowing", "tenant", 1,
		Target{CA: testKey(8), Serial: 5, NotAfter: 2_000_000_000}, Target{CA: testKey(5), Serial: 6, NotAfter: 2_000_000_000}), 6)
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"), both("s2"))), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonDidNotAct || e.ReasonServer != "s1" {
		t.Errorf("the entry under a delegate's CA has the verdict %+v; want it not carried, for not acting on s1", e)
	}
	if e := d.Entries[1]; !e.Carried || !slices.Equal(e.CarryOn, serverNames("s1", "s2")) {
		t.Errorf("the entry under the routine CA has the verdict %+v; want it carried on s1 and s2", e)
	}
}

func TestPlanCarryDoesNotCarryAnEntryThatRenderSkippedUnderHead(t *testing.T) {
	rec := carryStored(t, carryRev("narrowing", "tenant", 1, Target{CA: testKey(5), Principal: "ops@s1"}), 6)
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"), both("s2"))), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonDidNotAct || e.ReasonServer != "s1" || !slices.Equal(e.ActedOn, serverNames("s2")) {
		t.Errorf("the entry has the verdict %+v; want it acted on s2 only and not carried, for not acting on s1", e)
	}
}

func TestPlanCarryDoesNotCarryAnEntryOfARecordThatTheHeadDocumentCountsAtNoSigner(t *testing.T) {
	rec := carryStored(t, carryRev("narrowing", "tenant", 1, narrowingSerial(1)), 6)
	behind := both("s1")
	behind.Head = carryDoc("s1", []int{1, 2}, 3)
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, behind, both("s2"))), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonDidNotAct || e.ReasonServer != "s1" || !slices.Equal(e.ActedOn, serverNames("s2")) {
		t.Errorf("the entry has the verdict %+v; want it acted on s2 only and not carried, for not acting on s1", e)
	}
}

func TestPlanCarryJudgesTheRulesOnAServerWhereARetireEndedTheRecord(t *testing.T) {
	// The owner's retire q of r ends r on s1, but a helper is not sent q, so the verdict must not depend on it.
	r := carryStored(t, carryRev("narrowing", "tenant", 1, Target{CA: testKey(5), Principal: "ops@s1"}, narrowingSerial(2)), 6)
	q := carryStored(t, retiring(carryRev("owner", "server:s1", 2), r.ID), 2)
	servers := []CarryServer{both("s1"), both("s2")}
	withQ := listedRecord(t, mustPlan(t, carryInput([]Stored{r, q}, servers...)), r.ID)
	alone := listedRecord(t, mustPlan(t, carryInput([]Stored{r}, servers...)), r.ID)
	if len(withQ.Skipped) != 1 || withQ.Skipped[0].Server != "s1" {
		t.Fatalf("the record is skipped %v; want it skipped on s1 by q", withQ.Skipped)
	}
	for i, e := range withQ.Entries {
		if a := alone.Entries[i]; e.Carried != a.Carried || e.Reason != a.Reason || e.ReasonServer != a.ReasonServer {
			t.Errorf("entry %d has the verdict %+v with q and %+v without it; want the same", i, e.Verdict, a.Verdict)
		}
	}
	if e := withQ.Entries[0]; e.Carried || e.Reason != ReasonDidNotAct || e.ReasonServer != "s1" {
		t.Errorf("the entry for ops@s1 has the verdict %+v; want it not carried, for not acting on s1 where q ended the record", e)
	}
	if e := withQ.Entries[1]; !e.Carried || !slices.Equal(e.CarryOn, serverNames("s2")) {
		t.Errorf("the entry for serial 2 has the verdict %+v; want it carried on s2, where q left the record in", e)
	}
}

func TestPlanCarryDoesNotCarryAnEntryOnAPrincipalThatNextMakesAdmin(t *testing.T) {
	rec := carryStored(t, carryRev("narrowing", "tenant", 1, Target{CA: testKey(5), Principal: "deploy@s1"}), 6)
	promoted := both("s1")
	promoted.Next = nextDoc("s1", func(g *Grants) {
		g.Accounts = put(g.Accounts, "deploy", Account{RoutinePrincipals: NewList("deploy@s1"), AdminPrincipals: NewList("deploy@s1")})
	})
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, promoted, both("s2"))), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonRenderSkips || e.ReasonServer != "s1" ||
		!slices.Equal(e.ActedOn, serverNames("s1", "s2")) || !slices.Equal(e.LapsesOn, e.ActedOn) {
		t.Errorf("the entry has the verdict %+v; want it acted on both servers, not carried, for next's skip on s1, and lapsing on both by case 1", e)
	}
}

func TestPlanCarryDoesNotCarryAnEntryUnderACAThatNextDoesNotHold(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, Target{CA: testKey(8), ID: "build-1"}), 1)
	dropsCI := both("s1")
	dropsCI.Next = nextDoc("s1", func(g *Grants) { g.Delegations = Entries[Delegation]{} })
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, dropsCI, both("s2"))), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonOwnerRow || e.ReasonServer != "s1" {
		t.Errorf("the entry has the verdict %+v; want it not carried, for the owner's row on s1", e)
	}
}

func TestPlanCarryJudgesAnEntryUnderAnAdminKeysTwinApartFromOneUnderAnUnheldCA(t *testing.T) {
	rec := carryStored(t, carryRev("narrowing", "tenant", 1,
		Target{CA: testFIDOTwin(testKey(2)), Serial: 1, NotAfter: 2_000_000_000}, Target{CA: testKey(30), Serial: 2, NotAfter: 2_000_000_000}), 6)
	newServer := CarryServer{Name: "s3", InNext: true, Next: nextDoc("s3")}
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, newServer)), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonRenderSkips {
		t.Errorf("the entry under admin key 2's twin has the verdict %+v; want it not carried, for next's skip", e.Verdict)
	}
	if e := d.Entries[1]; e.Carried || e.Reason != ReasonOwnerRow {
		t.Errorf("the entry under a CA that no document holds has the verdict %+v; want it not carried, for the owner's row", e.Verdict)
	}
}

func TestPlanCarryDoesNotCarryARetireWhoseTargetIsNotServed(t *testing.T) {
	rec := carryStored(t, retiring(carryRev("owner", "tenant", 1), otherID), 1)
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"))), rec.ID)
	if r := d.Retires[0]; r.Served || r.Carried || r.Reason != ReasonTargetNotServed {
		t.Errorf("the retire has the verdict %+v; want an unserved target and no carry", r)
	}
}

func TestPlanCarryDoesNotCarryARetireThatTheHeadsPriceDidNotMeet(t *testing.T) {
	holdsRetire := carryStored(t, retiring(carryRev("owner", "tenant", 1), otherID), 2)
	plain := carryStored(t, carryRev("owner", "tenant", 2, routineSerial(3)), 2)
	for _, row := range []struct {
		name   string
		retire Revocation
		held   []Stored
	}{
		{"a target that holds a retire", retiring(carryRev("owner", "tenant", 3), holdsRetire.ID), []Stored{holdsRetire}},
		{"a record that its signatures do not support", retiring(carryRev("owner", "tenant", 4, Target{Key: testKey(2)}), plain.ID), []Stored{plain}},
	} {
		t.Run(row.name, func(t *testing.T) {
			q := carryStored(t, row.retire, 1)
			d := listedRecord(t, mustPlan(t, carryInput(append(row.held, q), both("s1"))), q.ID)
			if r := d.Retires[0]; !r.Served || r.Carried || r.Reason != ReasonDidNotAct || len(r.ActedOn) != 0 {
				t.Errorf("the retire has the verdict %+v; want a served target and a retire that did not act", r)
			}
		})
	}
}

func TestPlanCarryNarrowsATenantRecordToTheJudgedServersWhenABaseIsMissing(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	noBase := both("s1")
	noBase.Head = nil
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, noBase, both("s2"))), rec.ID)
	e := d.Entries[0]
	if !slices.Equal(d.Unjudged, serverNames("s1")) || !slices.Equal(e.CarryOn, serverNames("s2")) || d.CoversScope(e.CarryOn) {
		t.Errorf("the record leaves %v unjudged and carries on %v; want s1 unjudged and the carry on s2, short of the scope", d.Unjudged, e.CarryOn)
	}
}

func TestPlanCarryCarriesToAServerOfNextOnlyByNextAlone(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	newServer := CarryServer{Name: "s3", InNext: true, Next: nextDoc("s3")}
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"), newServer)), rec.ID)
	e := d.Entries[0]
	if !slices.Equal(e.CarryOn, serverNames("s1", "s3")) || !slices.Equal(e.ActedOn, serverNames("s1")) || !d.CoversScope(e.CarryOn) {
		t.Errorf("the entry is carried on %v and acted on %v; want it carried on s1 and s3 and acted on s1, nothing having acted on s3", e.CarryOn, e.ActedOn)
	}
}

func TestPlanCarryKeepsTenantScopeWhenOnlyAServerOfHeadIsLeftOut(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	gone := CarryServer{Name: "s4", InHead: true, Head: headDoc("s4")}
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"), gone)), rec.ID)
	if e := d.Entries[0]; !e.Carried || !d.CoversScope(e.CarryOn) {
		t.Errorf("the entry has the verdict %+v and the scope's servers are %v; want it carried on every server of next", e, d.Judged)
	}
}

func TestPlanCarrySkipsARecordOnAServerOnlyNextHoldsWhenARetireOfItReachesThere(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	s3, s4 := CarryServer{Name: "s3", InNext: true, Next: nextDoc("s3")}, CarryServer{Name: "s4", InHead: true, Head: headDoc("s4")}
	for _, row := range []struct {
		name    string
		retire  bool
		by      int
		servers []CarryServer
		listed  bool
	}{
		{"no retire", false, 0, []CarryServer{s3, s4}, true},
		{"a retire that acted under head on another server", true, 2, []CarryServer{s3, s4}, false},
		{"a retire of a listed record that next's document supports, with no server of head", true, 1, []CarryServer{s3}, false},
		{"a retire that no key of head signed and no listed record holds", true, 9, []CarryServer{s3, s4}, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			recs := []Stored{r}
			if row.retire {
				recs = append(recs, carryStored(t, retiring(carryRev("owner", "tenant", 2), r.ID), row.by))
			}
			if listed := mustPlan(t, carryInput(recs, row.servers...)).Find(r.ID) != nil; listed != row.listed {
				t.Errorf("the record is listed: %v; want %v", listed, row.listed)
			}
		})
	}
}

func TestPlanCarrySkipsARecordOnAServerOnlyNextHoldsWhenARetireMayHaveActedOnAHeadServerWithNoDocument(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	noBase := both("s1")
	noBase.Head = nil
	servers := []CarryServer{noBase, {Name: "s3", InNext: true, Next: nextDoc("s3")}}
	for _, row := range []struct {
		name    string
		by      int
		skipped bool
	}{
		{"a retire that head's keys fully support", 2, true},
		{"a retire that no key of head signed", 9, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			q := carryStored(t, retiring(carryRev("owner", "tenant", 2), r.ID), row.by)
			var want []Skip
			if row.skipped {
				want = []Skip{{Server: "s3", By: q.ID}}
			}
			d := listedRecord(t, mustPlan(t, carryInput([]Stored{r, q}, servers...)), r.ID)
			if !slices.Equal(d.Skipped, want) {
				t.Errorf("the record is skipped %v; want %v", d.Skipped, want)
			}
		})
	}
}

func TestPlanCarryListsARecordThatARetireEndedOnEveryJudgedServerWhenAnotherServerIsNotJudged(t *testing.T) {
	r := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	q := carryStored(t, retiring(carryRev("owner", "server:s1", 2), r.ID), 2)
	noBase := both("s2")
	noBase.Head = nil
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{r, q}, both("s1"), noBase)), r.ID)
	if !slices.Equal(d.Unjudged, serverNames("s2")) || len(d.Skipped) != 1 || len(d.Entries[0].CarryOn) != 0 {
		t.Errorf("the record is unjudged on %v, skipped %v and carried on %v; want s2 unjudged, s1 skipped and no carry", d.Unjudged, d.Skipped, d.Entries[0].CarryOn)
	}
}

func TestPlanCarryJudgesACase2RecordOnAServerWithNoNextDocumentAtNextsThreshold(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "server:s1", 1, Target{CA: testKey(5), Principal: "ops@s1"}), 1, 2)
	noNext := both("s1")
	noNext.Next = nil
	got := mustPlan(t, withThresholds(carryInput([]Stored{rec}, noNext), 0, 2))
	if d := listedRecord(t, got, rec.ID); d.Case != CaseBelowNeed || !slices.Equal(d.Unjudged, serverNames("s1")) {
		t.Errorf("the record is in case %d and unjudged on %v; want case 2 and s1 unjudged", d.Case, d.Unjudged)
	}
}

func TestPlanCarryJudgesACase2RecordByNextsKeysWhenNoServerOfNextIsInItsScope(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "server:s9", 1, Target{Key: testKey(10)}), 1, 2)
	got := mustPlan(t, withThresholds(carryInput([]Stored{rec}, both("s1")), 0, 2))
	if d := listedRecord(t, got, rec.ID); d.Case != CaseBelowNeed {
		t.Errorf("the record is in case %d; want case 2, priced by next's policy keys", d.Case)
	}
}

func TestPlanCarryDoesNotCarryARetireWhoseTargetHoldsARetireOnAServerOnlyNextHolds(t *testing.T) {
	holdsRetire := carryStored(t, retiring(carryRev("owner", "tenant", 1), otherID), 2)
	q := carryStored(t, retiring(carryRev("owner", "tenant", 2), holdsRetire.ID), 1)
	newServer := CarryServer{Name: "s3", InNext: true, Next: nextDoc("s3")}
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{holdsRetire, q}, newServer)), q.ID)
	if r := d.Retires[0]; r.Carried || r.Reason != ReasonDidNotAct || r.ReasonServer != "s3" {
		t.Errorf("the retire has the verdict %+v; want it not carried on s3, since its target holds a retire", r)
	}
}

func TestPlanCarryCarriesNothingOfARecordWithNoJudgedServerLeftToCarryOn(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "server:s1", 1, routineSerial(1)), 1)
	noBase := both("s1")
	noBase.Head = nil
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, noBase)), rec.ID)
	if e := d.Entries[0]; e.Carried || e.Reason != ReasonNoJudgedServer {
		t.Errorf("the entry has the verdict %+v; want it not carried, for no judged server", e)
	}
}

func TestPlanCarryRefusesInputOverItsBounds(t *testing.T) {
	servers := make([]CarryServer, maxCarryServers+1)
	keys := make([]DroppedKey, maxDropped+1)
	for _, row := range []struct {
		name string
		in   CarryInput
	}{
		{"more records than a coordinator stores for 1 server", CarryInput{Records: make([]Stored, serverCarryRecords()+1)}},
		{"more servers than 2 policies hold", CarryInput{Servers: servers}},
		{"more dropped keys than a policy holds", CarryInput{Change: CarryChange{Dropped: keys}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := PlanCarry(row.in); !errors.Is(err, ErrLimit) {
				t.Errorf("PlanCarry = %v; want ErrLimit", err)
			}
		})
	}
}

func TestPlanCarryAdmitsAsManyServersAsBothPoliciesHoldAndTheirRecords(t *testing.T) {
	for _, row := range []struct {
		name string
		in   CarryInput
		want error
	}{
		{"every host replaced", CarryInput{Servers: make([]CarryServer, maxCarryServers)}, ErrName},
		{"what a coordinator stores for 1 server at full rooms", carryInput(make([]Stored, serverCarryRecords()), both("s1")), ErrUnloadable},
		{"what a coordinator stores for each of 2 servers", carryInput(make([]Stored, serverCarryRecords()+1), both("s1"), both("s2")), ErrUnloadable},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := PlanCarry(row.in); !errors.Is(err, row.want) {
				t.Errorf("PlanCarry = %v; want %v, past the bounds", err, row.want)
			}
		})
	}
}

func TestPlanCarryRefusesInputThatNoCallerCouldHaveBuilt(t *testing.T) {
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1)), 1)
	other := carryRev("owner", "tenant", 1, routineSerial(1))
	other.Tenant = tenantB
	torn := rec
	torn.Load = func() ([]byte, error) { return []byte("{}"), nil }
	for _, row := range []struct {
		name string
		edit func(*CarryInput)
		want error
	}{
		{"a change that drops no key", func(in *CarryInput) { in.Change.Dropped = nil }, ErrInvalid},
		{"a dropped key of a delegate's role", func(in *CarryInput) { in.Change.Dropped[0].Role = "delegated:ci" }, ErrInvalid},
		{"a dropped key that is nil", func(in *CarryInput) { in.Change.Dropped[0].Key = nil }, ErrKey},
		{"a threshold of 0 in next", func(in *CarryInput) { in.Change.NextKeys.AdminThreshold = 0 }, ErrInvalid},
		{"a policy of another tenant", func(in *CarryInput) { in.Change.HeadKeys.Tenant = tenantB }, ErrScope},
		{"a server named twice", func(in *CarryInput) { in.Servers = append(in.Servers, both("s1")) }, ErrInvalid},
		{"a server of neither policy", func(in *CarryInput) { in.Servers[0].InHead, in.Servers[0].InNext = false, false }, ErrInvalid},
		{"a head document for a server that head does not hold", func(in *CarryInput) { in.Servers[0].InHead = false }, ErrInvalid},
		{"a document for another server", func(in *CarryInput) { in.Servers[0].Next = nextDoc("s2") }, ErrScope},
		{"a record of another tenant", func(in *CarryInput) { in.Records = []Stored{carryStored(t, other, 1)} }, ErrScope},
		{"a record held twice", func(in *CarryInput) { in.Records = []Stored{rec, rec} }, ErrDuplicateID},
		{"a record whose bytes are not its ID", func(in *CarryInput) { in.Records = []Stored{torn} }, ErrUnloadable},
		{"a record with no way to load its bytes", func(in *CarryInput) { in.Records = []Stored{{ID: rec.ID, Namespace: rec.Namespace}} }, ErrUnloadable},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := carryInput([]Stored{rec}, both("s1"))
			row.edit(&in)
			if _, err := PlanCarry(in); !errors.Is(err, row.want) {
				t.Errorf("PlanCarry = %v; want %v", err, row.want)
			}
		})
	}
}

func TestPlanCarryGivesACallerThatExtendsAVerdictsServersAListOfItsOwn(t *testing.T) {
	// Each caller that appends to one of the shared lists must get its own, or the second append writes over the first.
	rec := carryStored(t, carryRev("owner", "tenant", 1, routineSerial(1), routineSerial(2)), 1)
	d := listedRecord(t, mustPlan(t, carryInput([]Stored{rec}, both("s1"), both("s2"), both("s3"))), rec.ID)
	first, second := d.Entries[0], d.Entries[1]
	for _, lists := range []struct {
		name          string
		first, second []string
	}{
		{"CarryOn", first.CarryOn, second.CarryOn},
		{"ActedOn", first.ActedOn, second.ActedOn},
	} {
		if !slices.Equal(lists.first, serverNames("s1", "s2", "s3")) {
			t.Fatalf("the first entry's %s is %v; want s1, s2 and s3", lists.name, lists.first)
		}
		// Insert at the end writes into the list's own array when it has room, as append does.
		mine := slices.Insert(lists.first, len(lists.first), "mine")
		_ = slices.Insert(lists.second, len(lists.second), "theirs")
		if mine[3] != "mine" {
			t.Errorf("an append to the first entry's %s reads %q after an append to the second's; want its own %q", lists.name, mine[3], "mine")
		}
	}
}
