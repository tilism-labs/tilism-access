package bundle

import (
	"bytes"
	"cmp"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var hostNow = time.Unix(1_800_000_000, 0)

func refTo(rec Record, i int) Ref { return Ref{rec.ID(), uint64(i)} } //nolint:gosec // i is not negative

func serialsOf(r Revoked) []uint64 {
	var out []uint64
	for _, s := range r.Serials() {
		out = append(out, s.Serial)
	}
	slices.Sort(out)
	return out
}

func clearOf(t *testing.T, signers int, refs ...Ref) Record {
	t.Helper()
	rev := Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Clear: NewList(refs...)}
	keys := []int{1, 2}[:signers]
	return mustAdmit(t, revGrants(), nil, rev, keys...)
}

func TestRevokeEndsAnEntryOnlyWhenAClearHasTheSignaturesItNeeds(t *testing.T) {
	g := revGrants()
	routine := func(serials ...uint64) Record {
		var add []Target
		for _, s := range serials {
			add = append(add, Target{CA: testKey(5), Serial: s})
		}
		return mustAdmit(t, g, nil, record("owner", add...), 1)
	}
	admin := func(of Ref) Record {
		return mustAdmit(t, g, nil, record("owner", Target{CA: testKey(1), Serial: 7, Of: of}), 1, 2)
	}
	first, second := routine(1, 2, 3), admin(Ref{})
	copyOfFirst := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 2, NotAfter: 2_000_000_000, Of: refTo(first, 1)}), 6)
	copyOfSecond := admin(refTo(second, 0))
	for _, row := range []struct {
		name string
		recs []Record
		want []uint64
	}{
		{"no clear", []Record{first, second}, []uint64{1, 2, 3, 7}},
		{"a clear that names an entry", []Record{first, clearOf(t, 1, refTo(first, 1))}, []uint64{1, 3}},
		{"a clear that comes before its target", []Record{clearOf(t, 1, refTo(first, 1)), first}, []uint64{1, 3}},
		{"a clear of the original when only the copy is held", []Record{copyOfFirst, clearOf(t, 1, refTo(first, 1))}, nil},
		{"a clear of an entry of an admin CA by 1 admin key", []Record{second, clearOf(t, 1, refTo(second, 0))}, []uint64{7}},
		{"a clear of an admin entry's original by 1 admin key, which leaves the copy", []Record{copyOfSecond, clearOf(t, 1, refTo(second, 0))}, []uint64{7}},
		{"a clear of an entry of an admin CA by the quorum", []Record{second, clearOf(t, 2, refTo(second, 0))}, nil},
		{"2 clears of an admin entry, the quorum's first", []Record{second, clearOf(t, 2, refTo(second, 0)), clearOf(t, 1, refTo(second, 0))}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := serialsOf(Revoke(g, row.recs, hostNow)); !slices.Equal(got, row.want) {
				t.Errorf("Revoke revokes the serials %v; want %v", got, row.want)
			}
		})
	}
}

func retireOf(t *testing.T, signers int, ids ...string) Record {
	t.Helper()
	rev := Revocation{Tenant: tenantA, Role: "owner", Scope: "server:s2", TS: 1, Retire: NewList(ids...)}
	return mustAdmit(t, revGrants(), nil, rev, []int{1, 2}[:signers]...)
}

func TestRevokeDropsARecordOnlyWhenARetireHasTheSignaturesItNeeds(t *testing.T) {
	g := revGrants()
	routine := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 1}, Target{CA: testKey(5), Serial: 2}), 1)
	other := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 3}), 1)
	admin := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	retiresAdmin := retireOf(t, 2, admin.ID())
	mixedRev := record("owner", Target{CA: testKey(5), Serial: 9})
	mixedRev.Retire = NewList(routine.ID())
	mixed := mustAdmit(t, g, nil, mixedRev, 1)
	copyOfFirst := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 1, Of: refTo(routine, 0)}), 1)
	clearsAdmin := clearOf(t, 2, refTo(admin, 0))
	for _, row := range []struct {
		name string
		recs []Record
		want []uint64
	}{
		{"no retire", []Record{routine, other, admin}, []uint64{1, 2, 3, 7}},
		{"a retire of a record, which ends every entry of it", []Record{routine, other, retireOf(t, 1, routine.ID())}, []uint64{3}},
		{"a retire that comes before its target", []Record{retireOf(t, 1, routine.ID()), routine, other}, []uint64{3}},
		{"a retire of a record that needed the quorum, by 1 admin key", []Record{admin, retireOf(t, 1, admin.ID())}, []uint64{7}},
		{"a retire of a record that needed the quorum, by the quorum", []Record{admin, retiresAdmin}, nil},
		{"a retire by the quorum of a record that holds a clear, which ends the clear", []Record{admin, clearsAdmin, retireOf(t, 2, clearsAdmin.ID())}, []uint64{7}},
		{"a retire of a record whose entry has a copy, which keeps the copy", []Record{routine, copyOfFirst, other, retireOf(t, 1, routine.ID())}, []uint64{1, 3}},
		{"a retire of a record that retires, which keeps its entries", []Record{routine, other, mixed, retireOf(t, 1, mixed.ID())}, []uint64{3, 9}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := serialsOf(Revoke(g, row.recs, hostNow)); !slices.Equal(got, row.want) {
				t.Errorf("Revoke revokes the serials %v; want %v", got, row.want)
			}
		})
	}
}

func TestRetireOfARecordThatHoldsClearsNeedsWhatItsClearsNeeded(t *testing.T) {
	g := revGrants()
	admin := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	routine := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 1}), 1)
	byQuorum, byOne := clearOf(t, 2, refTo(admin, 0)), clearOf(t, 1, refTo(admin, 0))
	routineByTwo := clearOf(t, 2, refTo(routine, 0))
	unheld := clearOf(t, 1, Ref{validRef.Record, 0})
	for _, row := range []struct {
		name   string
		recs   []Record
		target Record
		by     int
		want   bool
	}{
		{"a clear of an admin entry that the quorum signed, retired by 1 key", []Record{admin, byQuorum}, byQuorum, 1, false},
		{"a clear of an admin entry that the quorum signed, retired by the quorum", []Record{admin, byQuorum}, byQuorum, 2, true},
		{"a clear of an admin entry that 1 key signed, retired by 1 key", []Record{admin, byOne}, byOne, 1, false},
		{"a clear of a routine entry that 2 keys signed, retired by 1 key", []Record{routine, routineByTwo}, routineByTwo, 1, false},
		{"a clear of an entry that is not held, retired by 1 key", []Record{unheld}, unheld, 1, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			recs := append(slices.Clone(row.recs), retireOf(t, row.by, row.target.ID()))
			if got := retiredIDs(newScope(g), recs)[row.target.ID()]; got != row.want {
				t.Errorf("retired = %v; want %v", got, row.want)
			}
		})
	}
}

func TestAnEntryIsEndedByTheDocumentNowAndNotTheOneItWasAdmittedUnder(t *testing.T) {
	g := revGrants()
	withThreshold := func(n uint64) Grants {
		d := revGrants()
		d.AdminThreshold = n
		return d
	}
	adminNow := revGrants()
	adminNow.AdminKeys = NewList(testKey(1), testKey(2), testKey(20))
	breakGlassNow := revGrants()
	breakGlassNow.BreakGlass = NewList(testKey(10), testKey(20))
	admin := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(1), Serial: 7}), 1, 2)
	copyOfAdmin := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(1), Serial: 7, Of: refTo(admin, 0)}), 1, 2)
	key := mustAdmit(t, g, nil, record("owner", Target{Key: testKey(20)}), 1)
	for _, row := range []struct {
		name string
		recs []Record
		now  Grants
		want int
	}{
		{"a clear of an admin entry that 2 keys signed, when the threshold is 3", []Record{admin, clearOf(t, 2, refTo(admin, 0))}, withThreshold(3), 1},
		{"a clear that names the original of an admin entry copied elsewhere, when the threshold is 3",
			[]Record{admin, copyOfAdmin, clearOf(t, 2, refTo(admin, 0))}, withThreshold(3), 2},
		{"a retire of an admin record that 2 keys signed, when the threshold is 3", []Record{admin, retireOf(t, 2, admin.ID())}, withThreshold(3), 1},
		{"a clear by 1 key of a key entry for a key that is now an admin key", []Record{key, clearOf(t, 1, refTo(key, 0))}, adminNow, 1},
		{"a clear by 1 key of a key entry for a key that is now a break-glass key", []Record{key, clearOf(t, 1, refTo(key, 0))}, breakGlassNow, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			if n := len(active(newScope(row.now), row.recs, hostNow)); n != row.want {
				t.Errorf("%d entries are in force; want %d", n, row.want)
			}
		})
	}
}

func TestSpentIsTrueOnlyWhenEveryEntryExpiresMoreThan7DaysBeforeTheMark(t *testing.T) {
	const week = 7 * 24 * 3600
	mark := time.Unix(1_800_000_000, 0)
	serial := func(notAfter int64) Target { return Target{CA: testKey(5), Serial: 1, NotAfter: notAfter} }
	add := func(ts ...Target) Revocation { return Revocation{Add: NewList(ts...)} }
	for _, row := range []struct {
		name string
		rec  Revocation
		want bool
	}{
		{"an entry more than 7 days past the mark", add(serial(mark.Unix() - week - 1)), true},
		{"an entry exactly 7 days past the mark", add(serial(mark.Unix() - week)), false},
		{"an entry that has not expired", add(serial(mark.Unix() + 1)), false},
		{"every entry past, and 1 entry with no expiry", add(serial(1), Target{CA: testKey(5), Principal: "a@s2"}), false},
		{"2 entries past and 1 that has not expired", add(serial(1), serial(1), serial(mark.Unix())), false},
		{"a record with no add entry", Revocation{}, false},
		{"entries past and a clear", Revocation{Add: NewList(serial(1)), Clear: NewList(validRef)}, false},
		{"entries past and a retire", Revocation{Add: NewList(serial(1)), Retire: NewList(validRef.Record)}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := Spent(row.rec, mark); got != row.want {
				t.Errorf("Spent = %v; want %v", got, row.want)
			}
		})
	}
}

func TestRetirableListsTheRecordsWithNothingLeftInForceThatTheOwnerMayRetire(t *testing.T) {
	const past, long = 1_000_000_000, 2_000_000_000
	g := revGrants()
	expired := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: past}), 6)
	expired2 := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 2, NotAfter: past}), 6)
	live := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 3, NotAfter: long}), 6)
	elsewhere := expired
	elsewhere.rev.Scope = "server:s3"
	cleared := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 4}), 1)
	for _, row := range []struct {
		name string
		recs []Record
		want []string
	}{
		{"a record whose entries are long past their expiry", []Record{expired}, []string{expired.ID()}},
		{"2 such records, in order of their IDs", []Record{expired2, expired}, slices.Sorted(slices.Values([]string{expired.ID(), expired2.ID()}))},
		{"a record with an entry in force", []Record{live}, nil},
		{"a record whose entries are cleared, and not the clear", []Record{cleared, clearOf(t, 1, refTo(cleared, 0))}, []string{cleared.ID()}},
		{"a record that the owner retired", []Record{expired, retireOf(t, 1, expired.ID())}, nil},
		{"a record for another server", []Record{elsewhere}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := Retirable(g, row.recs, hostNow); !slices.Equal(got, row.want) {
				t.Errorf("Retirable = %v; want %v", got, row.want)
			}
		})
	}
}

func TestRevokeStopsCountingAnEntry7DaysAfterItsNotAfter(t *testing.T) {
	const notAfter = 1_000_000_000
	g := revGrants()
	rec := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: notAfter}, Target{CA: testKey(5), ID: "no-expiry"}), 6)
	day := int64(24 * 3600)
	for _, row := range []struct {
		name  string
		at    int64
		count int
	}{
		{"7 days after, which still counts", notAfter + 7*day, 2},
		{"a second past 7 days, when the serial stops counting and the entry with no expiry stays", notAfter + 7*day + 1, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := Revoke(g, []Record{rec}, time.Unix(row.at, 0))
			if got := len(r.Serials()) + len(r.IDs()); got != row.count {
				t.Errorf("%d entries count at %d; want %d", got, row.at, row.count)
			}
		})
	}
}

func TestRevokeCountsOnlyTheRecordsOfItsServer(t *testing.T) {
	g := revGrants()
	other, otherTenant := g, g
	other.Server, otherTenant.Tenant = "s3", tenantB
	tenantWide := record("owner", Target{CA: testKey(5), Serial: 3})
	tenantWide.Scope = "tenant"
	recs := []Record{
		mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 1}), 1),
		mustAdmit(t, other, nil, func() Revocation {
			r := record("owner", Target{CA: testKey(5), Serial: 2})
			r.Scope = "server:s3"
			return r
		}(), 1),
		mustAdmit(t, g, nil, tenantWide, 1),
		mustAdmit(t, otherTenant, nil, func() Revocation {
			r := record("owner", Target{CA: testKey(5), Serial: 4})
			r.Tenant = tenantB
			return r
		}(), 1),
	}
	if got := serialsOf(Revoke(g, recs, hostNow)); !slices.Equal(got, []uint64{1, 3}) {
		t.Errorf("Revoke revokes the serials %v on s2 of a1; want the record for s2 and the one for the tenant, [1 3]", got)
	}
}

func TestRevokeListsWhatItRevokesOnceAndInAnOrderThatDoesNotDependOnTheRecords(t *testing.T) {
	g := revGrants()
	a := mustAdmit(t, g, nil, record("owner", Target{Key: testKey(21)}, Target{CA: testKey(5), Serial: 9}, Target{CA: testKey(5), ID: "z"}, Target{Key: testKey(20)}), 1)
	b := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Serial: 2}, Target{CA: testKey(5), ID: "a"}, Target{Key: testKey(20)}, Target{CA: testKey(1), Serial: 2}), 1, 2)
	c := mustAdmit(t, g, nil, record("narrowing", Target{CA: testKey(5), Serial: 9, NotAfter: 2_000_000_000}), 6)
	got, flipped := Revoke(g, []Record{a, b, c}, hostNow), Revoke(g, []Record{c, b, a}, hostNow)
	if !reflect.DeepEqual(got, flipped) {
		t.Errorf("the order of the records changes the result:\n%+v\n%+v", got, flipped)
	}
	if len(got.Keys()) != 4 || len(got.Serials()) != 3 || len(got.IDs()) != 2 {
		t.Errorf("Revoke lists %d keys, %d serials and %d IDs; want 4 (2 keys and their FIDO twins), 3 and 2, each once", len(got.Keys()), len(got.Serials()), len(got.IDs()))
	}
	byKey := func(a, b ssh.PublicKey) int { return bytes.Compare(a.Marshal(), b.Marshal()) }
	if !slices.IsSortedFunc(got.Keys(), byKey) ||
		!slices.IsSortedFunc(got.Serials(), func(a, b CertSerial) int { return cmp.Or(byKey(a.CA, b.CA), cmp.Compare(a.Serial, b.Serial)) }) ||
		!slices.IsSortedFunc(got.IDs(), func(a, b CertID) int { return cmp.Or(byKey(a.CA, b.CA), cmp.Compare(a.ID, b.ID)) }) {
		t.Errorf("a list is not sorted by CA and then by value: %+v", got)
	}
}

func TestRevokeSkipsAnEntryThatWouldRevokeAdminAccessOfTheDocumentNow(t *testing.T) {
	for _, row := range []struct {
		name    string
		rev     Revocation
		signers []int
		now     func(*Grants)
		want    int
	}{
		{"an agent's key entry, for a key that is now an admin key", record("agent", Target{Key: testKey(4)}), []int{3},
			func(g *Grants) { g.AdminKeys = NewList(testKey(1), testKey(2), testKey(4)) }, 1},
		{"an agent's key entry, for a key that is now a break-glass key", record("agent", Target{Key: testKey(4)}), []int{3},
			func(g *Grants) { g.BreakGlass = NewList(testKey(10), testKey(4)) }, 1},
		{"a narrowing serial, under a CA that is now an admin key", record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: 2_000_000_000}), []int{6},
			func(g *Grants) { g.RoutineCA, g.AdminKeys = testKey(30), NewList(testKey(1), testKey(2), testKey(5)) }, 1},
		{"an owner key entry by 1 signature, for a key that is now an admin key", record("owner", Target{Key: testKey(20)}), []int{1},
			func(g *Grants) { g.AdminKeys = NewList(testKey(1), testKey(2), testKey(20)) }, 1},
		{"an owner key entry by the quorum, for a key that is now an admin key, which only a grants document removes", record("owner", Target{Key: testKey(20)}), []int{1, 2},
			func(g *Grants) { g.AdminKeys = NewList(testKey(1), testKey(2), testKey(20)) }, 1},
		{"an owner key entry by the quorum, for a key that is now a break-glass key", record("owner", Target{Key: testKey(20)}), []int{1, 2},
			func(g *Grants) { g.BreakGlass = NewList(testKey(10), testKey(20)) }, 1},
		{"an owner serial by the quorum, under a CA that is now an admin key, which the quorum may revoke", record("owner", Target{CA: testKey(5), Serial: 1}), []int{1, 2},
			func(g *Grants) { g.RoutineCA, g.AdminKeys = testKey(30), NewList(testKey(1), testKey(2), testKey(5)) }, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			rec := mustAdmit(t, g, nil, row.rev, row.signers...)
			now := g
			row.now(&now)
			got := Revoke(now, []Record{rec}, hostNow)
			skipped, revoked := got.Skipped(), len(got.Keys())+len(got.Serials())
			if len(skipped) != row.want || (row.want == 0) != (revoked > 0) {
				t.Fatalf("Revoke skips %d entries and revokes %d; want %d skipped", len(skipped), revoked, row.want)
			}
			if row.want > 0 && (skipped[0].Record != rec.ID() || skipped[0].Index != 0) {
				t.Errorf("the skipped entry is %+v; want entry 0 of %s", skipped[0], rec.ID())
			}
			if back := Revoke(g, []Record{rec}, hostNow); len(back.Skipped()) != 0 || len(back.Keys())+len(back.Serials()) == 0 {
				t.Errorf("Revoke of the earlier document skips %d entries and revokes %d", len(back.Skipped()), len(back.Keys())+len(back.Serials()))
			}
		})
	}
}

func TestRevokeListsBothFormsOfAKey(t *testing.T) {
	withApp := func(g *Grants) {
		g.Agents = put(g.Agents, "agent-m", Agent{Keys: NewList(testFIDOTwinFor(testKey(4), "ssh:agent"))})
	}
	for _, row := range []struct {
		name  string
		edit  func(*Grants)
		entry string
		want  []string
	}{
		{"a plain key, which has its FIDO twin", nil, testKey(20), []string{testKey(20), testFIDOTwin(testKey(20))}},
		{"a FIDO key, which has its plain key", nil, testFIDOTwin(testKey(20)), []string{testKey(20), testFIDOTwin(testKey(20))}},
		{"a key that the document holds as the entry names it, which is listed once", nil, testKey(4), []string{testKey(4), testFIDOTwin(testKey(4))}},
		{"a key that the document holds as a FIDO key with another application", withApp, testKey(4),
			[]string{testKey(4), testFIDOTwin(testKey(4)), testFIDOTwinFor(testKey(4), "ssh:agent")}},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			if row.edit != nil {
				row.edit(&g)
			}
			rec := mustAdmit(t, g, nil, record("owner", Target{Key: row.entry}), 1)
			var got, want []string
			for _, k := range Revoke(g, []Record{rec}, hostNow).Keys() {
				got = append(got, string(k.Marshal()))
			}
			for _, line := range row.want {
				k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
				if err != nil {
					t.Fatal(err)
				}
				want = append(want, string(k.Marshal()))
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("Revoke lists %d keys, and they are not the %d of the key's forms", len(got), len(want))
			}
		})
	}
}

func subGrants() Grants {
	g := revGrants()
	editAccount(&g, "logs", func(a *Account) {
		a.Bounded = NewList(Line{CA: "routine", Principal: "logs@s2", Command: "/bin/a"}, Line{CA: "routine", Principal: "logs@s2", Command: "/bin/b"})
	})
	return g
}

func twin(n int) ssh.PublicKey {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testFIDOTwin(testKey(n))))
	if err != nil {
		panic(err)
	}
	return k
}

func editAccount(g *Grants, name string, f func(*Account)) {
	a, _ := g.Accounts.Get(name)
	f(&a)
	g.Accounts = put(g.Accounts, name, a)
}

func editDelegation(g *Grants, name string, f func(*Delegation)) {
	d, _ := g.Delegations.Get(name)
	f(&d)
	g.Delegations = put(g.Delegations, name, d)
}

func TestSubtractRemovesWhatTheEntriesNameFromTheLinesAndNothingElse(t *testing.T) {
	none := NewList[string]()
	emptied := ents(Entry[List[string]]{Name: "ci", Value: none})
	for _, row := range []struct {
		name string
		from func(*Grants)
		in   Revoked
		want func(*Grants)
	}{
		{"nothing revoked", nil, Revoked{}, func(*Grants) {}},
		{"a routine principal, which takes the routine lines that name it", nil, Revoked{principals: []caPrincipal{{pub(5), "logs@s2"}}},
			func(g *Grants) {
				editAccount(g, "logs", func(a *Account) { a.RoutinePrincipals, a.Bounded = none, NewList[Line]() })
			}},
		{"a routine line, which takes the lines with that command only", nil, Revoked{lines: []caLine{{pub(5), "logs@s2", "/bin/a"}}},
			func(g *Grants) {
				editAccount(g, "logs", func(a *Account) { a.Bounded = NewList(Line{CA: "routine", Principal: "logs@s2", Command: "/bin/b"}) })
			}},
		{"a routine principal that a delegate added, which takes it from the delegated principals", nil, Revoked{principals: []caPrincipal{{pub(5), "ci-job@s2"}}},
			func(g *Grants) { editAccount(g, "deploy", func(a *Account) { a.Delegated = emptied }) }},
		{"a delegate's principal, which takes the delegation's lines and not the routine principal", nil, Revoked{principals: []caPrincipal{{pub(8), "deploy@s2"}}},
			func(g *Grants) { editAccount(g, "deploy", func(a *Account) { a.Bounded = NewList[Line]() }) }},
		{"a delegate's principal that it added, which takes it from the delegation's delegated principals", nil, Revoked{principals: []caPrincipal{{pub(8), "ci-job@s2"}}},
			func(g *Grants) { editAccount(g, "deploy", func(a *Account) { a.Delegated = emptied }) }},
		{"an admin principal, which takes it from the admin principals", nil, Revoked{principals: []caPrincipal{{pub(1), "ops@s2"}}},
			func(g *Grants) { editAccount(g, "ops", func(a *Account) { a.AdminPrincipals = none }) }},
		{"a routine principal that is also an admin principal's name", nil, Revoked{principals: []caPrincipal{{pub(5), "ops@s2"}}}, func(*Grants) {}},
		{"a principal under a CA that the document does not hold", nil, Revoked{principals: []caPrincipal{{pub(30), "logs@s2"}}}, func(*Grants) {}},
		{"the FIDO twin of the routine CA's key, which takes every routine principal, delegated principal and line with it", nil, Revoked{keys: []ssh.PublicKey{twin(5)}},
			func(g *Grants) {
				g.RoutineCA = ""
				editAccount(g, "deploy", func(a *Account) { a.RoutinePrincipals, a.Delegated = none, emptied })
				editAccount(g, "logs", func(a *Account) { a.RoutinePrincipals, a.Bounded = none, NewList[Line]() })
			}},
		{"1 of a delegation's 2 keys, which leaves its lines", nil, Revoked{keys: pubs(8)},
			func(g *Grants) { editDelegation(g, "ci", func(d *Delegation) { d.Keys = NewList(testKey(9)) }) }},
		{"both of a delegation's keys, which takes its lines and delegated principals", nil, Revoked{keys: pubs(8, 9)},
			func(g *Grants) {
				editDelegation(g, "ci", func(d *Delegation) { d.Keys = none })
				editAccount(g, "deploy", func(a *Account) { a.Bounded, a.Delegated = NewList[Line](), emptied })
			}},
		{"the FIDO twin of an admin key", nil, Revoked{keys: []ssh.PublicKey{twin(1)}}, func(g *Grants) { g.AdminKeys = NewList(testKey(2)) }},
		{"a break-glass key", nil, Revoked{keys: pubs(10)}, func(g *Grants) { g.BreakGlass = none }},
		{"a bounded line of a delegation that the document does not have, which has no CA to trust it", func(g *Grants) {
			editAccount(g, "logs", func(a *Account) { a.Bounded = NewList(Line{CA: "gone", Principal: "logs@s2"}) })
		}, Revoked{}, func(g *Grants) { editAccount(g, "logs", func(a *Account) { a.Bounded = NewList[Line]() }) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			want, from := subGrants(), subGrants()
			if row.from != nil {
				row.from(&from)
			}
			row.want(&want)
			got := row.in.Subtract(from)
			if g, w := grantsBytes(t, got), grantsBytes(t, want); string(g) != string(w) {
				t.Errorf("Subtract leaves\n%s\nwant\n%s", g, w)
			}
		})
	}
}

func TestRevokedTakesTheAgentByItsKeyOrItsRoutineID(t *testing.T) {
	g := revGrants()
	for _, row := range []struct {
		name  string
		entry Target
		takes bool
	}{
		{"a key entry on the agent's key", Target{Key: testKey(4)}, true},
		{"an ID entry for the agent's name under the routine CA", Target{CA: testKey(5), ID: "agent-m"}, true},
		{"an ID entry for the agent's name under a delegation's CA", Target{CA: testKey(8), ID: "agent-m"}, false},
		{"an ID entry for the agent's name under an admin CA, which the name indexes and agentMay refuses", Target{CA: testKey(1), ID: "agent-m"}, false},
		{"a key entry on a key that no agent holds", Target{Key: testKey(3)}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rec := mustAdmit(t, g, nil, record("owner", row.entry), 1, 2)
			taken := Revoke(g, []Record{rec}, hostNow).Taken(g)
			got := make([]bool, 4)
			var wg sync.WaitGroup
			for i := range got {
				wg.Add(1)
				go func() {
					defer wg.Done()
					got[i] = taken("agent-m")
				}()
			}
			wg.Wait()
			for _, ans := range got {
				if ans != row.takes {
					t.Errorf("Taken(agent-m) = %v; want %v", ans, row.takes)
				}
			}
			if taken("ghost") {
				t.Error("Taken(ghost) = true for an agent that the document does not hold")
			}
		})
	}
}

func TestRevokedPrincipalsAndLinesReachTheLinesThatSubtractWrites(t *testing.T) {
	g := subGrants()
	rec := mustAdmit(t, g, nil, record("owner", Target{CA: testKey(5), Principal: "deploy@s2"}, Target{CA: testKey(5), Principal: "logs@s2", Command: "/bin/a"}), 1)
	got := Revoke(g, []Record{rec}, hostNow).Subtract(g)
	want := subGrants()
	editAccount(&want, "deploy", func(a *Account) { a.RoutinePrincipals = NewList[string]() })
	editAccount(&want, "logs", func(a *Account) { a.Bounded = NewList(Line{CA: "routine", Principal: "logs@s2", Command: "/bin/b"}) })
	if g, w := grantsBytes(t, got), grantsBytes(t, want); string(g) != string(w) {
		t.Errorf("the lines after Revoke and Subtract are\n%s\nwant\n%s", g, w)
	}
}
