package bundle

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func revGrants() Grants {
	g := baseGrants()
	d := Delegation{Quorum: 1, Expires: 4_000_000_000, Scope: DelegationScope{Hosts: NewList("s2")}}
	dev, docs := d, d
	dev.Keys, dev.Scope.Kinds = NewList(testKey(11)), NewList("cert")
	docs.Keys, docs.Scope.Kinds = NewList(testKey(12)), NewList("policy")
	g.Delegations = put(put(g.Delegations, "dev", dev), "docs", docs)
	return g
}

func pub(n int) ssh.PublicKey {
	k, err := ssh.NewPublicKey(testSeed(n).Public())
	if err != nil {
		panic(err)
	}
	return k
}

func pubs(nums ...int) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, n := range nums {
		out = append(out, pub(n))
	}
	return out
}

func record(role string, add ...Target) Revocation {
	return Revocation{Tenant: tenantA, Role: role, Scope: "server:s2", TS: 1, Add: NewList(add...)}
}

func admitRecord(g Grants, held []Record, rev Revocation, signers ...int) (Record, error) {
	raw, err := canon.Encode(&rev)
	if err != nil {
		return Record{}, err
	}
	return admit(g, held, rev, RecordID(raw), pubs(signers...), hostNow)
}

func mustAdmit(t testing.TB, g Grants, held []Record, rev Revocation, signers ...int) Record {
	t.Helper()
	r, err := admitRecord(g, held, rev, signers...)
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	return r
}

func TestAdmitAcceptsWhatEachRoleMayRevoke(t *testing.T) {
	for _, row := range []struct {
		name    string
		edit    func(*Grants)
		rev     Revocation
		signers []int
		needs   []int
	}{
		{"an owner key entry for a read key", nil, record("owner", Target{Key: testKey(3)}), []int{1}, []int{1}},
		{"an owner entry under the routine CA, by 1 admin key", nil,
			record("owner", Target{CA: testKey(5), Serial: 1}, Target{CA: testKey(5), Principal: "deploy@s2"}), []int{1}, []int{1, 1}},
		{"an owner entry under a delegate's CA", nil, record("owner", Target{CA: testKey(8), ID: "x"}), []int{2}, []int{1}},
		{"an owner entry under an admin CA, by the quorum", nil, record("owner", Target{CA: testKey(1), Serial: 1}), []int{1, 2}, []int{2}},
		{"an owner clear, by 1 admin key", nil, Revocation{Tenant: tenantA, Role: "owner", Scope: "tenant", TS: 1, Clear: NewList(validRef)}, []int{1}, nil},
		{"a narrowing serial that carries its expiry, a principal and a line", nil,
			record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: 2}, Target{CA: testKey(5), Principal: "a@s2"},
				Target{CA: testKey(5), Principal: "a@s2", Command: "/a"}), []int{6}, []int{1, 1, 1}},
		{"a narrowing ID without an expiry", nil, record("narrowing", Target{CA: testKey(5), ID: "x"}), []int{6}, []int{1}},
		{"an agent's key as its FIDO twin", nil, record("agent", Target{Key: testFIDOTwin(testKey(4))}), []int{3}, []int{1}},
		{"an agent's ID under the routine CA and under a delegate's CA", nil,
			record("agent", Target{CA: testKey(5), ID: "agent-m"}, Target{CA: testKey(8), ID: "agent-m"}), []int{3}, []int{1, 1}},
		{"a delegate's serial and ID under its own CA", nil, record("delegated:ci", Target{CA: testKey(9), Serial: 1}, Target{CA: testKey(8), ID: "x"}), []int{9}, []int{1, 1}},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			if row.edit != nil {
				row.edit(&g)
			}
			rec := mustAdmit(t, g, nil, row.rev, row.signers...)
			var needs []int
			for _, it := range rec.items {
				needs = append(needs, it.need)
			}
			if fmt.Sprint(needs) != fmt.Sprint(row.needs) || rec.Signers() != len(row.signers) {
				t.Errorf("admitted with needs %v and %d signers; want %v and %d", needs, rec.Signers(), row.needs, len(row.signers))
			}
		})
	}
}

func TestAdmitRefusesWhatARoleMayNotRevoke(t *testing.T) {
	for _, row := range []struct {
		name    string
		edit    func(*Grants)
		rev     Revocation
		signers []int
		want    error
		via     string
	}{
		{"a record of another tenant", nil, func() Revocation { r := record("owner", Target{Key: testKey(3)}); r.Tenant = tenantB; return r }(), []int{1}, ErrScope, "tenant"},
		{"a record for another server", nil, func() Revocation { r := record("owner", Target{Key: testKey(3)}); r.Scope = "server:s3"; return r }(), []int{1}, ErrScope, "server"},
		{"a delegation that is not in the document", nil, record("delegated:nope", Target{CA: testKey(8), ID: "x"}), []int{8}, ErrScope, "no delegation"},
		{"a delegation that signs documents and not certificates", nil, record("delegated:docs", Target{CA: testKey(12), ID: "x"}), []int{12}, ErrScope, "does not sign certificates"},
		{"a narrowing record in a document with no narrowing key", func(g *Grants) { g.NarrowingKey = "" },
			record("narrowing", Target{CA: testKey(5), ID: "x"}), []int{6}, ErrScope, "no narrowing key"},
		{"a delegate's record signed by the key of another delegation", nil, record("delegated:ci", Target{CA: testKey(8), ID: "x"}), []int{11}, ErrQuorum, "need 1"},

		{"an owner entry under a CA that the document does not hold, signed by no admin key", nil, record("owner", Target{CA: testKey(30), Serial: 1}), []int{6}, ErrScope, "does not hold"},
		{"an owner entry by a key that is no admin key", nil, record("owner", Target{CA: testKey(5), Serial: 1}), []int{6}, ErrQuorum, "need 1"},

		{"a narrowing key entry in a document that has no routine CA", func(g *Grants) { g.RoutineCA = "" },
			record("narrowing", Target{Key: testKey(3)}), []int{6}, ErrScope, "routine CA only"},
		{"a narrowing entry under a delegate's CA", nil, record("narrowing", Target{CA: testKey(8), ID: "x"}), []int{6}, ErrScope, "routine CA only"},
		{"a narrowing serial without its certificate's expiry", nil, record("narrowing", Target{CA: testKey(5), Serial: 1}), []int{6}, ErrScope, "expiry"},

		{"an agent key entry for a key that is no agent's", nil, record("agent", Target{Key: testKey(5)}), []int{3}, ErrScope, "agent's own key"},
		{"an agent ID that is no agent's", nil, record("agent", Target{CA: testKey(5), ID: "ops"}), []int{3}, ErrScope, "agent's own key"},
		{"an agent named like an admin certificate's ID, with that ID under an admin CA", func(g *Grants) {
			g.Agents = put(g.Agents, "ops", Agent{Keys: NewList(testKey(13))})
		}, record("agent", Target{CA: testKey(1), ID: "ops"}), []int{3}, ErrScope, "agent's own key"},

		{"a delegate's principal entry", nil, record("delegated:ci", Target{CA: testKey(8), Principal: "a@s2"}), []int{8}, ErrScope, "own CA only"},
		{"a delegate's entry under the CA of another delegation", nil, record("delegated:ci", Target{CA: testKey(11), ID: "x"}), []int{8}, ErrScope, "own CA only"},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			if row.edit != nil {
				row.edit(&g)
			}
			_, err := admitRecord(g, nil, row.rev, row.signers...)
			if !errors.Is(err, row.want) || !strings.Contains(err.Error(), row.via) {
				t.Errorf("admit = %v; want %v, with %q", err, row.want, row.via)
			}
		})
	}
}

// Each entry is also admitted by the owner's quorum, which keeps the record of an entry that the agent role refuses, so
// Names has a record to read in every row.
func TestRecordNamesAgreesWithTheAgentRoleOfAdmit(t *testing.T) {
	g := revGrants()
	g.Agents = put(g.Agents, "ops", Agent{Keys: NewList(testKey(13))})
	for _, row := range []struct {
		name   string
		entry  Target
		agent  string
		names  bool
		admits bool
	}{
		{"a key entry for the agent's key", Target{Key: testKey(4)}, "agent-m", true, true},
		{"an ID entry under the routine CA", Target{CA: testKey(5), ID: "agent-m"}, "agent-m", true, true},
		{"an ID entry under a delegate's CA", Target{CA: testKey(8), ID: "agent-m"}, "agent-m", true, true},
		{"an ID entry under an admin CA, for an agent named like it", Target{CA: testKey(1), ID: "ops"}, "ops", false, false},
		{"an ID entry for another agent", Target{CA: testKey(5), ID: "ops"}, "agent-m", false, true},
		{"a key entry for the key of another agent", Target{Key: testKey(13)}, "agent-m", false, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := admitRecord(g, nil, record("agent", row.entry), 3)
			rec := mustAdmit(t, g, nil, record("owner", row.entry), 1, 2)
			if got := rec.Names(g, row.agent); got != row.names || (err == nil) != row.admits {
				t.Errorf("Names = %v and the agent role admits = %v; want %v and %v (admit: %v)", got, err == nil, row.names, row.admits, err)
			}
		})
	}
}

func TestAnOwnerRecordWithTooFewSignaturesIsKeptWithItsVerdict(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*Grants)
		rev  Revocation
	}{
		{"an entry under an admin CA", nil, record("owner", Target{CA: testKey(1), Serial: 1}, Target{CA: testKey(5), Serial: 51})},
		{"a key entry for a break-glass key", nil, record("owner", Target{Key: testKey(10)}, Target{CA: testKey(5), Serial: 51})},
		{"a key entry for the FIDO twin of an admin key", nil, record("owner", Target{Key: testFIDOTwin(testKey(2))}, Target{CA: testKey(5), Serial: 51})},
		{"an entry for the root account", func(g *Grants) { g.RootAccount = "rescue" },
			record("owner", Target{CA: testKey(5), Principal: "rescue@s2"}, Target{CA: testKey(5), Serial: 51})},
		{"an entry for the break-glass account", func(g *Grants) { g.BreakGlassAccount = "glass" },
			record("owner", Target{CA: testKey(5), Principal: "glass@s2"}, Target{CA: testKey(5), Serial: 51})},
		{"an entry for the admin principal root@s2 under the routine CA", nil,
			record("owner", Target{CA: testKey(5), Principal: "root@s2"}, Target{CA: testKey(5), Serial: 51})},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			if row.edit != nil {
				row.edit(&g)
			}
			rec, err := admitRecord(g, nil, row.rev, 1)
			if err != nil || !rec.Refused() {
				t.Fatalf("admit = %v, refused %v; want the record kept with its verdict", err, rec.Refused())
			}
			st := stored(t, row.rev, 1)
			fromStream, err := RevokeFrom(g, seq(st), hostNow)
			if err != nil {
				t.Fatal(err)
			}
			for name, got := range map[string]Revoked{"Revoke": Revoke(g, []Record{rec}, hostNow), "RevokeFrom": fromStream} {
				if s := serialsOf(got); !slices.Equal(s, []uint64{51}) || len(got.principals) != 0 || len(got.skipped) != 1 || got.skipped[0].Index != 0 {
					t.Errorf("%s revokes serials %v and %d principals and skips %v; want serial 51 only, with entry 0 skipped", name, s, len(got.principals), got.skipped)
				}
			}
		})
	}
}

func TestAnOwnerRecordOfTheQuorumWithALineUnderAnAdminCAIsKeptWithItsVerdict(t *testing.T) {
	g := revGrants()
	rev := record("owner", Target{CA: testKey(1), Principal: "ops@s2", Command: "/a"}, Target{CA: testKey(5), Serial: 51})
	rec, err := admitRecord(g, nil, rev, 1, 2)
	if err != nil || !rec.Refused() {
		t.Fatalf("admit = %v, refused %v; want the record kept with its verdict", err, rec.Refused())
	}
	fromStream, err := RevokeFrom(g, seq(stored(t, rev, 1, 2)), hostNow)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := Revoke(g, []Record{rec}, hostNow), fromStream; !slices.Equal(serialsOf(a), serialsOf(b)) || len(a.lines) != len(b.lines) || len(a.skipped) != len(b.skipped) {
		t.Errorf("Revoke gives %+v and RevokeFrom %+v; want the same", a, b)
	}
}

func TestAnOwnerRecordWithAnEntryUnderAMissingCAIsKeptAndTheEntryWaits(t *testing.T) {
	g := revGrants()
	rev := record("owner", Target{CA: testKey(30), Serial: 1}, Target{CA: testKey(5), Serial: 51})
	rec, err := admitRecord(g, nil, rev, 1)
	if err != nil || !rec.Refused() {
		t.Fatalf("admit = %v, refused %v; want the record kept with its verdict", err, rec.Refused())
	}
	fromStream, err := RevokeFrom(g, seq(stored(t, rev, 1)), hostNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]Revoked{"Revoke": Revoke(g, []Record{rec}, hostNow), "RevokeFrom": fromStream} {
		if s := serialsOf(got); !slices.Equal(s, []uint64{1, 51}) || len(got.skipped) != 0 {
			t.Errorf("%s revokes serials %v and skips %v; want both serials, the one under the missing CA left for the KRL to hold back, and nothing skipped", name, s, got.skipped)
		}
	}
}

type heldRev struct {
	rev     Revocation
	signers []int
}

func heldRecords(role string, n, start, per int, notAfter int64) []heldRev {
	var out []heldRev
	for first := 0; first < n; first += per {
		var add []Target
		for i := first; i < min(first+per, n); i++ {
			add = append(add, Target{CA: testKey(5), Serial: uint64(start + i), NotAfter: notAfter}) //nolint:gosec // both are not negative
		}
		rev := record(role, add...)
		rev.TS = uint64(first)
		out = append(out, heldRev{rev, []int{1}})
	}
	return out
}

func asStored(t testing.TB, held []heldRev) []Stored {
	t.Helper()
	out := make([]Stored, len(held))
	for i, h := range held {
		out[i] = stored(t, h.rev, h.signers...)
	}
	return out
}

func asRecords(t testing.TB, held []heldRev) []Record {
	t.Helper()
	out := make([]Record, len(held))
	for i, st := range asStored(t, held) {
		rev := held[i].rev
		items, err := newItems(rev)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = Record{id: st.ID, rev: rev, signers: len(held[i].signers), items: items, keys: pubs(held[i].signers...)}
	}
	return out
}

func admitBoth(t testing.TB, held []heldRev, rev Revocation, signer int) (slice, stream error) {
	t.Helper()
	_, slice = admitRecord(revGrants(), asRecords(t, held), rev, signer)
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatal(err)
	}
	g := revGrants()
	s := newScope(g)
	_, stream = admitFrom(s, newAdmitSource(s, seq(asStored(t, held)...)), rev, RecordID(raw), pubs(signer), hostNow)
	return slice, stream
}

func TestAdmitCapsTheEntriesOfEachRolePerServer(t *testing.T) {
	const long, past = 2_000_000_000, 1_000_000_000
	room := func(role string, n int) []heldRev { return heldRecords(role, n, 1, 400, long) }
	elsewhere := room("agent", 5_000)
	for i := range elsewhere {
		elsewhere[i].rev.Scope = "server:s3"
	}
	copyOf := func(role string, h []heldRev, serial uint64, notAfter int64) Revocation {
		return record(role, Target{CA: testKey(5), Serial: serial, NotAfter: notAfter, Of: Ref{stored2ID(t, h[0]), 0}})
	}
	owner := func(rev Revocation, signers ...int) heldRev { return heldRev{rev, signers} }
	clearAll := func(h []heldRev) []heldRev {
		var out []heldRev
		for _, r := range h {
			refs := make([]Ref, r.rev.Add.Len())
			for i := range refs {
				refs[i] = Ref{stored2ID(t, r), uint64(i)}
			}
			rev := record("owner")
			rev.TS, rev.Clear = r.rev.TS, NewList(refs...)
			out = append(out, owner(rev, 1, 2))
		}
		return out
	}
	clearOne := func(h []heldRev) heldRev {
		rev := record("owner")
		rev.Clear = NewList(Ref{stored2ID(t, h[0]), 0})
		return owner(rev, 1, 2)
	}
	retireAll := func(h []heldRev) heldRev {
		ids := make([]string, len(h))
		for i, r := range h {
			ids[i] = stored2ID(t, r)
		}
		rev := record("owner")
		rev.Retire = NewList(ids...)
		return owner(rev, 1)
	}
	agentEntry := record("agent", Target{CA: testKey(5), ID: "agent-m"})
	idle := func(role string, n int) []heldRev { return heldRecords(role, n, 1, 1, past) }
	more := func(h []heldRev, rest ...heldRev) []heldRev { return append(slicesClone(h), rest...) }
	narrowingFull := room("narrowing", 20_000)
	otherRole := room("owner", 1)
	otherRole[0].signers = []int{1}
	for _, row := range []struct {
		name   string
		held   []heldRev
		rev    Revocation
		signer int
		want   error
	}{
		{"a narrowing record that takes the key past 20,000", narrowingFull,
			record("narrowing", Target{CA: testKey(5), Serial: 99_999, NotAfter: long}), 6, ErrCap},
		{"an agent record that takes the read keys past 5,000", room("agent", 5_000), agentEntry, 3, ErrCap},
		{"a delegate record that takes the delegate past 5,000", room("delegated:ci", 5_000),
			record("delegated:ci", Target{CA: testKey(8), ID: "x"}), 8, ErrCap},
		{"a narrowing record that takes the key to exactly 20,000", room("narrowing", 19_999),
			record("narrowing", Target{CA: testKey(5), Serial: 99_999, NotAfter: long}), 6, nil},
		{"a narrowing record that repeats an entry the key holds", narrowingFull,
			record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: long}), 6, ErrCap},
		{"a narrowing record whose entry consolidates a held one, so the 2 count once", narrowingFull, copyOf("narrowing", narrowingFull, 1, long), 6, nil},
		{"a narrowing record whose entry consolidates a held one but expires later", narrowingFull, copyOf("narrowing", narrowingFull, 1, long+1), 6, ErrCap},
		{"a narrowing record whose entry names another entry of the key in its of", narrowingFull, copyOf("narrowing", narrowingFull, 99_999, long), 6, ErrCap},
		{"2 entries that consolidate an entry of another role, which is no original of this role's", append(room("narrowing", 19_999), otherRole...),
			record("narrowing", Target{CA: testKey(5), Serial: 1, NotAfter: long, Of: Ref{stored2ID(t, otherRole[0]), 0}},
				Target{CA: testKey(5), Serial: 1, NotAfter: long, Of: Ref{stored2ID(t, otherRole[0]), 0}}), 6, ErrCap},
		{"a delegate record when another delegate holds 5,000", room("delegated:dev", 5_000), record("delegated:ci", Target{CA: testKey(8), ID: "x"}), 8, nil},
		{"an owner record when the owner holds 30,000", heldRecords("owner", 30_000, 1, 400, 0), record("owner", Target{CA: testKey(5), Serial: 99_999}), 1, nil},
		{"an agent record when 5,000 held entries are long past their expiry", heldRecords("agent", 5_000, 1, 400, past), agentEntry, 3, nil},
		{"an agent record when 5,000 held entries are cleared", more(room("agent", 5_000), clearAll(room("agent", 5_000))...), agentEntry, 3, nil},
		{"an agent record whose own entry is long past its expiry, when 5,000 are held", room("agent", 5_000),
			record("agent", Target{CA: testKey(5), ID: "agent-m", NotAfter: past}), 3, nil},
		{"an agent record with an entry in force, when 1,001 held records have none", idle("agent", 1_001), agentEntry, 3, nil},
		{"an agent record when 5,000 held entries are of a record that the owner retired", more(room("agent", 5_000), retireAll(room("agent", 5_000))), agentEntry, 3, nil},
		{"an agent record when the 5,000 held entries are for another server", elsewhere, agentEntry, 3, nil},
		{"a record when an owner cleared 1 of the 20,000", more(narrowingFull, clearOne(narrowingFull)),
			record("narrowing", Target{CA: testKey(5), Serial: 99_999, NotAfter: long}), 6, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			slice, stream := admitBoth(t, row.held, row.rev, row.signer)
			if !errors.Is(slice, row.want) {
				t.Errorf("admit over a slice = %v; want %v", slice, row.want)
			}
			if !errors.Is(stream, row.want) {
				t.Errorf("admit over a stream = %v; want %v", stream, row.want)
			}
		})
	}
}

func slicesClone[S ~[]E, E any](s S) S { return append(S(nil), s...) }

func stored2ID(t testing.TB, h heldRev) string {
	t.Helper()
	return stored(t, h.rev, h.signers...).ID
}

func TestCheckStoredCapsEveryEntryARoleHoldsOnAServerWhateverItsVerdict(t *testing.T) {
	stored := func(role, tenant, scope string, n int) Revocation {
		return Revocation{Tenant: tenant, Role: role, Scope: scope, Add: NewList(make([]Target, n)...)}
	}
	const s2 = "server:s2"
	for _, row := range []struct {
		name  string
		held  []Revocation
		rev   Revocation
		times int
		want  error
	}{
		{"a narrowing record that takes the key to exactly twice its cap", []Revocation{stored("narrowing", tenantA, s2, 39_999)},
			stored("narrowing", tenantA, s2, 1), 2, nil},
		{"a narrowing record that takes the key past twice its cap", []Revocation{stored("narrowing", tenantA, s2, 40_000)},
			stored("narrowing", tenantA, s2, 1), 2, ErrCap},
		{"a record whose entry copies a held one of the same content, at exactly twice the cap", []Revocation{stored("narrowing", tenantA, s2, 40_000)},
			Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r0", 0}})}, 2, nil},
		{"a record whose 2 entries copy 1 held entry, so that the second counts", []Revocation{stored("narrowing", tenantA, s2, 40_000)},
			Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r0", 0}}, Target{Of: Ref{"r0", 0}})}, 2, ErrCap},
		{"a record that copies a copy of a copy of a held entry, which is never an original",
			[]Revocation{stored("narrowing", tenantA, s2, 40_000),
				{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r0", 0}})},
				{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r1", 0}})}},
			Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r2", 0}})}, 2, ErrCap},
		{"a record whose entry copies a held one with other content", []Revocation{stored("narrowing", tenantA, s2, 40_000)},
			Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Serial: 9, Of: Ref{"r0", 0}})}, 2, ErrCap},
		{"a record whose entry copies a record that is not held", []Revocation{stored("narrowing", tenantA, s2, 40_000)},
			Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r9", 0}})}, 2, ErrCap},
		{"the same record at 4 times the cap", []Revocation{stored("narrowing", tenantA, s2, 40_000)}, stored("narrowing", tenantA, s2, 1), 4, nil},
		{"an agent record past twice the read keys' cap", []Revocation{stored("agent", tenantA, s2, 10_000)}, stored("agent", tenantA, s2, 1), 2, ErrCap},
		{"a delegate record past twice the delegate's cap", []Revocation{stored("delegated:ci", tenantA, s2, 10_000)},
			stored("delegated:ci", tenantA, s2, 1), 2, ErrCap},
		{"a delegate record when another delegate holds 10,000", []Revocation{stored("delegated:dev", tenantA, s2, 10_000)},
			stored("delegated:ci", tenantA, s2, 1), 2, nil},
		{"an agent record when the narrowing key holds 40,000", []Revocation{stored("narrowing", tenantA, s2, 40_000)}, stored("agent", tenantA, s2, 1), 2, nil},
		{"a record of the tenant, when a record for the whole tenant is held", []Revocation{stored("narrowing", tenantA, "tenant", 40_000)},
			stored("narrowing", tenantA, "tenant", 1), 2, ErrCap},
		{"a record for 1 server, when records for the tenant are held", []Revocation{stored("narrowing", tenantA, "tenant", 40_000)},
			stored("narrowing", tenantA, s2, 1), 2, ErrCap},
		{"a record when the 40,000 held entries are for another server", []Revocation{stored("narrowing", tenantA, "server:s3", 40_000)},
			stored("narrowing", tenantA, s2, 1), 2, nil},
		{"a record when the 40,000 held entries are of another tenant", []Revocation{stored("narrowing", tenantB, s2, 40_000)},
			stored("narrowing", tenantA, s2, 1), 2, nil},
		{"a record for another server than the one asked about", nil, stored("narrowing", tenantA, "server:s9", 1), 2, ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckStored(keptSeq(kept(row.held...)), Kept{ID: "new", Rev: row.rev}, "s2", 2, row.times, nil); !errors.Is(err, row.want) {
				t.Errorf("CheckStored = %v; want %v", err, row.want)
			}
		})
	}
}

func keptSeq(ks []Kept) iter.Seq2[Kept, error] {
	return func(yield func(Kept, error) bool) {
		for _, k := range ks {
			if !yield(k, nil) {
				return
			}
		}
	}
}

func kept(revs ...Revocation) []Kept {
	out := make([]Kept, len(revs))
	for i, r := range revs {
		out[i] = Kept{ID: fmt.Sprintf("r%d", i), Rev: r}
	}
	return out
}

func TestCheckStoredCountsOnlyTheRecordsThatAreStillInTheDigestSet(t *testing.T) {
	full := Revocation{Tenant: tenantA, Role: "narrowing", Scope: "server:s2", Add: NewList(make([]Target, 40_000)...)}
	next := Revocation{Tenant: tenantA, Role: "narrowing", Scope: "server:s2", Add: NewList(Target{})}
	held := keptSeq(kept(full))
	if err := CheckStored(held, Kept{ID: "new", Rev: next}, "s2", 2, 2, nil); !errors.Is(err, ErrCap) {
		t.Fatalf("with the record in the digest set, CheckStored = %v; want ErrCap", err)
	}
	if err := CheckStored(held, Kept{ID: "new", Rev: next}, "s2", 2, 2, func(id string) bool { return id != "r0" }); err != nil {
		t.Errorf("with the record out of the digest set, CheckStored = %v; want none", err)
	}
}

func TestCheckSafetyNetStopsARoleAt4TimesItsCapInEntriesRecordsAndBytes(t *testing.T) {
	const s2 = "server:s2"
	of := func(role string, records, entries, clears, bytes int) []Kept {
		out := make([]Kept, records)
		for i := range out {
			out[i] = Kept{ID: fmt.Sprintf("r%d", i), Rev: Revocation{Tenant: tenantA, Role: role, Scope: s2}}
		}
		out[0].Rev.Add, out[0].Rev.Clear, out[0].Bytes = NewList(make([]Target, entries)...), NewList(make([]Ref, clears)...), bytes
		return out
	}
	signed := func(k Kept, n int) Kept {
		k.Signers = n
		return k
	}
	signedHeld := func(ks []Kept, n int) []Kept {
		ks[0].Signers = n
		return ks
	}
	copyOf := Kept{ID: "new", Bytes: 1, Rev: Revocation{Tenant: tenantA, Role: "narrowing", Scope: s2, Add: NewList(Target{Of: Ref{"r0", 0}})}}
	scoped := func(ks []Kept, scope string) []Kept {
		ks[0].Rev.Scope = scope
		return ks
	}
	next := func(role, scope string) Kept {
		return Kept{ID: "new", Rev: Revocation{Tenant: tenantA, Role: role, Scope: scope, Add: NewList(Target{})}, Bytes: 1}
	}
	for _, row := range []struct {
		name string
		held []Kept
		rec  Kept
		want error
	}{
		{"a narrowing record that takes the key to exactly 80,000 entries", of("narrowing", 1, 79_999, 0, 0), next("narrowing", s2), nil},
		{"a narrowing record that takes the key past 80,000 entries", of("narrowing", 1, 80_000, 0, 0), next("narrowing", s2), ErrCap},
		{"an agent record that takes the read keys past 20,000 entries", of("agent", 1, 20_000, 0, 0), next("agent", s2), ErrCap},
		{"an owner record that takes the owner to exactly the narrowing key's 80,000 entries", of("owner", 1, 79_999, 0, 0), next("owner", s2), nil},
		{"an owner record that takes the owner past the narrowing key's 80,000 entries", of("owner", 1, 80_000, 0, 0), next("owner", s2), ErrCap},
		{"a record that takes the role past 80,000 entries by clears", of("owner", 1, 0, 80_000, 0), next("owner", s2), ErrCap},
		{"a narrowing record that takes the key to exactly 80,000 records", of("narrowing", 79_999, 0, 0, 0), next("narrowing", s2), nil},
		{"a narrowing record that takes the key past 80,000 records", of("narrowing", 80_000, 0, 0, 0), next("narrowing", s2), ErrCap},
		{"a narrowing record that takes the key to exactly 64 MiB", of("narrowing", 1, 0, 0, 64<<20-1), next("narrowing", s2), nil},
		{"a narrowing record that takes the key past 64 MiB", of("narrowing", 1, 0, 0, 64<<20), next("narrowing", s2), ErrCap},
		{"an agent record when the narrowing key holds 80,000 entries", of("narrowing", 1, 80_000, 0, 0), next("agent", s2), nil},
		{"a narrowing record when the 80,000 held entries are for another server", scoped(of("narrowing", 1, 80_000, 0, 0), "server:s3"), next("narrowing", s2), nil},
		{"a narrowing record when the 80,000 held entries are for the whole tenant", scoped(of("narrowing", 1, 80_000, 0, 0), "tenant"), next("narrowing", s2), ErrCap},
		{"a record for another server than the one asked about", nil, next("narrowing", "server:s3"), ErrScope},
		{"an owner record that meets admin_threshold when the owner's room is full", of("owner", 1, 80_000, 0, 0), signed(next("owner", s2), 2), nil},
		{"an owner record that meets admin_threshold, when the quorum's records hold exactly the narrowing key's 80,000 entries",
			signedHeld(of("owner", 1, 79_999, 0, 0), 2), signed(next("owner", s2), 2), nil},
		{"an owner record that meets admin_threshold, when the quorum's records hold more than the narrowing key's entries",
			signedHeld(of("owner", 1, 80_000, 0, 0), 2), signed(next("owner", s2), 2), ErrCap},
		{"an owner record that meets admin_threshold, when the quorum's records hold 64 MiB", signedHeld(of("owner", 1, 0, 0, 64<<20), 2), signed(next("owner", s2), 2), ErrCap},
		{"an owner record with 1 signature, under admin_threshold of 2, when the room is full", of("owner", 1, 80_000, 0, 0), signed(next("owner", s2), 1), ErrCap},
		{"an owner record with 1 signature when the 80,000 held entries meet admin_threshold", signedHeld(of("owner", 1, 80_000, 0, 0), 2),
			signed(next("owner", s2), 1), nil},
		{"a narrowing record with 2 signatures when the key's room is full", of("narrowing", 1, 80_000, 0, 0), signed(next("narrowing", s2), 2), ErrCap},
		{"a narrowing record whose entry copies a held one of the same content, at exactly 80,000 entries", of("narrowing", 1, 80_000, 0, 0), copyOf, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckSafetyNet(keptSeq(row.held), row.rec, "s2", 2); !errors.Is(err, row.want) {
				t.Errorf("CheckSafetyNet = %v; want %v", err, row.want)
			}
		})
	}
}

func testVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil {
		t.Fatal(err)
	}
	return newVerifier(t, keygen)
}

func signedBy(t *testing.T, v *sshsig.OpenSSHVerifier, namespace string, msg []byte, nums ...int) Parsed {
	t.Helper()
	var armored [][]byte
	for _, n := range nums {
		signer, err := ssh.NewSignerFromKey(testSeed(n))
		if err != nil {
			t.Fatal(err)
		}
		a, err := sshsig.Sign(signer, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		armored = append(armored, a)
	}
	ver, err := v.VerifyAll(context.WithoutCancel(t.Context()), pubs(nums...), namespace, msg, armored, len(nums))
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	p, err := Parse(ver)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestAdmitTakesTheSignersAndTheIDFromTheVerifiedRecord(t *testing.T) {
	v := testVerifier(t)
	raw := revocationBytes(t, record("owner", Target{CA: testKey(1), Serial: 1}))
	rec, err := Admit(revGrants(), nil, signedBy(t, v, NamespaceRevokeOwner, raw, 1, 2), hostNow)
	if err != nil || rec.Signers() != 2 || rec.ID() != RecordID(raw) {
		t.Errorf("Admit = %v, %d signers, ID %s; want 2 signers, ID %s", err, rec.Signers(), rec.ID(), RecordID(raw))
	}
	if r := rec.Revocation(); r.Role != "owner" {
		t.Errorf("the record's role is %q", r.Role)
	}
	grants := signedBy(t, v, NamespaceGrants, []byte(grantsDoc()), 1)
	if _, err := Admit(revGrants(), nil, grants, hostNow); !errors.Is(err, ErrInvalid) {
		t.Errorf("Admit of a grants document = %v; want ErrInvalid", err)
	}
}

func TestNamespaceKeysAreTheKeysTheVerifierTrustsForTheNamespace(t *testing.T) {
	noNarrowing := revGrants()
	noNarrowing.NarrowingKey = ""
	noSync := revGrants()
	noSync.SyncKeys = List[string]{}
	for _, c := range []struct {
		name, namespace string
		g               Grants
		want            []ssh.PublicKey
		ok              bool
	}{
		{"owner", NamespaceRevokeOwner, revGrants(), pubs(1, 2), true},
		{"narrowing", NamespaceRevokeNarrowing, revGrants(), pubs(6), true},
		{"narrowing with no narrowing key", NamespaceRevokeNarrowing, noNarrowing, nil, true},
		{"agent", NamespaceRevokeAgent, revGrants(), pubs(3), true},
		{"delegated", NamespaceRevokeDelegated, revGrants(), pubs(8, 9, 11), true},
		{"sync", NamespaceSync, revGrants(), pubs(7), true},
		{"sync with no sync keys", NamespaceSync, noSync, nil, true},
		{"grants", NamespaceGrants, revGrants(), pubs(1, 2), true},
		{"delegated grants", NamespaceGrantsDelegated, revGrants(), pubs(8, 9, 12), true},
		{"one this package does not know", "tlmaccess-read", revGrants(), nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := NamespaceKeys(c.g, c.namespace)
			if ok != c.ok || !sameKeys(got, c.want) {
				t.Errorf("NamespaceKeys = %d keys, %v; want %d keys, %v", len(got), ok, len(c.want), c.ok)
			}
		})
	}
}

func sameKeys(a, b []ssh.PublicKey) bool {
	blobs := func(ks []ssh.PublicKey) []string {
		var out []string
		for _, k := range ks {
			out = append(out, blob(k))
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(blobs(a), blobs(b))
}
