package bundle

import (
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

var delegatedNow = time.Unix(1_900_000_000, 0)

func checkDelegated(applied, next Grants, id string, now time.Time) error {
	if err := checkDelegatedStep(applied, next, id); err != nil {
		return err
	}
	d, _ := applied.Delegations.Get(id)
	return checkLive(id, d, now)
}

func delegatedApplied() Grants {
	g := baseGrants()
	g.Delegations = put(g.Delegations, "certs", Delegation{
		Keys: NewList(testKey(30)), Quorum: 1, Expires: 4_000_000_000,
		Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("cert"), Accounts: NewList("deploy", "mixed")},
	})
	g.Delegations = put(g.Delegations, "other", Delegation{
		Keys: NewList(testKey(31)), Quorum: 1, Expires: 4_000_000_000,
		Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("policy"), Accounts: NewList("web", "shared", "mixed")},
	})
	d, _ := g.Delegations.Get("ci")
	d.Scope.Accounts = NewList("deploy", "web", "site", "mixed", "shared")
	g.Delegations = put(g.Delegations, "ci", d)
	g.Accounts = put(g.Accounts, "deploy", Account{
		RoutinePrincipals: NewList("deploy@s2"),
		Bounded: NewList(
			Line{CA: "ci", Principal: "deploy@s2", Command: "/usr/local/bin/deploy"},
			Line{CA: "certs", Principal: "deploy@s2", Command: "/usr/local/bin/other"},
		),
		Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2")}),
	})
	g.Accounts = put(g.Accounts, "web", Account{})
	g.Accounts = put(g.Accounts, "shared", Account{Delegated: ents(Entry[List[string]]{Name: "other", Value: NewList("shared@s2")})})
	g.Accounts = put(g.Accounts, "site", Account{AdminPrincipals: NewList("site@s2")})
	g.Accounts = put(g.Accounts, "mixed", Account{
		RoutinePrincipals: NewList("ci-job@s2"), Bounded: NewList(Line{CA: "certs", Principal: "mixed@s2"}),
		Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2")}),
	})
	return g
}

func TestDelegateCheckRefusesAChangeOutsideTheDelegation(t *testing.T) {
	for _, row := range []struct {
		name string
		id   string
		now  time.Time
		edit func(next *Grants)
		via  string
	}{
		{name: "the principal account@server added to the delegated principals of its own delegation, on an account in scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("web@s2")})})
		}},
		{name: "the principal account@server added beside one that is not", edit: func(n *Grants) {
			a := mustAccount(n, "mixed")
			a.Delegated = ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2", "mixed@s2")})
			n.Accounts = put(n.Accounts, "mixed", a)
		}},
		{name: "a delegated principal of its own removed", edit: func(n *Grants) {
			a := mustAccount(n, "deploy")
			a.Delegated = Entries[List[string]]{}
			n.Accounts = put(n.Accounts, "deploy", a)
		}},
		{name: "a routine principal removed, and the chain's own fields moved on", edit: func(n *Grants) {
			a := mustAccount(n, "deploy")
			a.RoutinePrincipals = List[string]{}
			n.Accounts = put(n.Accounts, "deploy", a)
			n.Version, n.Previous = 3, "sha256:"+strings.Repeat("1", 64)
		}},
		{name: "a bounded line of its own removed", edit: func(n *Grants) {
			a := mustAccount(n, "deploy")
			a.Bounded = NewList(a.Bounded.At(1))
			n.Accounts = put(n.Accounts, "deploy", a)
		}},
		{name: "an account with no admin principals and no line of another CA removed", edit: func(n *Grants) { n.Accounts = dropEntry(n.Accounts, "web") }},

		{name: "a delegation that is not in the applied document", id: "nobody", edit: func(*Grants) {}, via: "no delegation"},
		{name: "a delegation that signs certificates and not documents", edit: func(*Grants) {}, via: "does not sign documents", id: "certs"},
		{name: "a delegation after it expires", now: time.Unix(4_000_000_001, 0), edit: func(*Grants) {}, via: "expired"},
		{name: "a server that is not in the delegation's hosts", edit: func(n *Grants) { n.Server = "s3" }, via: "does not cover server"},

		{name: "an expiry cut short, which drops the delegated lines of every delegation", edit: func(n *Grants) { n.Expires = 1 }, via: "expires is not the delegation's"},

		{name: "an admin principal added", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{AdminPrincipals: NewList("web@s2")})
		}, via: "admin principals changed"},
		{name: "a bounded line added", edit: func(n *Grants) {
			a := mustAccount(n, "deploy")
			a.Bounded = NewList(append(items(a.Bounded), Line{CA: "ci", Principal: "deploy@s2", Command: "/bin/x"})...)
			n.Accounts = put(n.Accounts, "deploy", a)
		}, via: "bounded line was added"},
		{name: "the principal account@server added to routine_principals, which are the owner's", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{RoutinePrincipals: NewList("web@s2")})
		}, via: "adds to delegated only"},
		{name: "a principal of another account added to the delegated principals of an account in scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("deploy@s2")})})
		}, via: "the only one a delegate may add"},
		{name: "a principal for another server added to the delegated principals of an account in scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("web@s3")})})
		}, via: "the only one a delegate may add"},
		{name: "a delegated principal added on an account outside the scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "logs", Account{RoutinePrincipals: NewList("logs@s2"), Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("logs@s2")})})
		}, via: "outside delegation"},
		{name: "an empty list added for another delegation", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "web", Account{Delegated: ents(Entry[List[string]]{Name: "other", Value: NewList[string]()})})
		}, via: "a list of principals of delegation \"other\" was added"},
		{name: "a principal added to the delegated principals of another delegation", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "shared", Account{Delegated: ents(Entry[List[string]]{Name: "other", Value: NewList("shared@s2", "shared-2@s2")})})
		}, via: "the principals of delegation \"other\" changed"},
		{name: "the delegated principals of another delegation removed", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "shared", Account{})
		}, via: "were removed, and they are not delegation"},
		{name: "an account with the delegated principals of another delegation removed", edit: func(n *Grants) {
			n.Accounts = dropEntry(n.Accounts, "shared")
		}, via: "has principals of delegation"},
		{name: "a routine principal added to an account outside the scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "logs", Account{RoutinePrincipals: NewList("logs@s2", "logs-2@s2")})
		}, via: "outside delegation"},
		{name: "a routine principal removed from an account outside the scope", edit: func(n *Grants) {
			n.Accounts = put(n.Accounts, "logs", Account{})
		}, via: "outside delegation"},
		{name: "an account outside the scope added", edit: func(n *Grants) { n.Accounts = put(n.Accounts, "new", Account{}) }, via: "outside delegation"},
		{name: "a bounded line of another CA removed", edit: func(n *Grants) {
			a := mustAccount(n, "deploy")
			a.Bounded = NewList(a.Bounded.At(0))
			n.Accounts = put(n.Accounts, "deploy", a)
		}, via: "is not delegation \"ci\"'s"},
		{name: "an account outside the scope removed", edit: func(n *Grants) { n.Accounts = dropEntry(n.Accounts, "logs") }, via: "outside delegation"},
		{name: "an account with admin principals removed", edit: func(n *Grants) { n.Accounts = dropEntry(n.Accounts, "site") }, via: "has admin principals"},
		{name: "an account with a bounded line of another CA removed", edit: func(n *Grants) { n.Accounts = dropEntry(n.Accounts, "mixed") }, via: "has a bounded line of \"certs\""},
	} {
		t.Run(row.name, func(t *testing.T) {
			applied := delegatedApplied()
			next := applied
			row.edit(&next)
			id, now := row.id, row.now
			if id == "" {
				id = "ci"
			}
			if now.IsZero() {
				now = delegatedNow
			}
			err := checkDelegated(applied, next, id, now)
			switch {
			case row.via == "" && err != nil:
				t.Errorf("checkDelegated = %v; want the change allowed", err)
			case row.via != "" && (err == nil || !strings.Contains(err.Error(), row.via)):
				t.Errorf("checkDelegated = %v; want a refusal with %q", err, row.via)
			}
		})
	}
}

func mustAccount(g *Grants, name string) Account {
	a, _ := g.Accounts.Get(name)
	return a
}

func items[T any](l List[T]) []T {
	out := make([]T, 0, l.Len())
	for _, v := range l.All() {
		out = append(out, v)
	}
	return out
}

func dropEntry[V any](e Entries[V], name string) Entries[V] {
	var pairs []Entry[V]
	for p := range e.All() {
		if p.Name != name {
			pairs = append(pairs, p)
		}
	}
	return ents(pairs...)
}

func TestDelegateCheckLeavesEveryFieldButTheAccountsAndTheChainsToTheOwner(t *testing.T) {
	applied := delegatedApplied()
	d, _ := applied.Delegations.Get("ci")
	d.Scope.Hosts = NewList("s2", "s9")
	applied.Delegations = put(applied.Delegations, "ci", d)
	other := Grants{
		Tenant: tenantB, Server: "s9", Version: 9, Previous: "sha256:" + strings.Repeat("1", 64), Expires: 1_000_000_000, ConfirmBy: 900_000_000,
		AdminKeys: NewList(testKey(21)), AdminThreshold: 1, RecoveryKeys: NewList(testKey(21)), ReadKeys: NewList(testKey(22)),
		Agents:    ents(Entry[Agent]{Name: "x", Value: Agent{Keys: NewList(testKey(23))}}),
		RoutineCA: testKey(24), RoutineCAOperator: names.OperatorCustomer, NarrowingKey: testKey(25),
		SyncKeys: NewList(testKey(26)), RoutineSyncHours: 5,
		Delegations: ents(Entry[Delegation]{Name: "zz", Value: Delegation{Keys: NewList(testKey(28)), Quorum: 1, Expires: 5, Scope: DelegationScope{Hosts: NewList("s9"), Kinds: NewList("cert")}}}),
		Accounts:    ents(Entry[Account]{Name: "zz", Value: Account{}}),
		Roles:       ents(Entry[AccessRole]{Name: "zz", Value: AccessRole{Account: "zz"}}),
		RootAccount: "rr", BreakGlassAccount: "bb", BreakGlass: NewList(testKey(27)), HostCert: "x", HostCertKeep: true,
	}
	typ := reflect.TypeFor[Grants]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		t.Run(name, func(t *testing.T) {
			next := applied
			from, to := reflect.ValueOf(other).Field(i), reflect.ValueOf(&next).Elem().Field(i)
			if reflect.DeepEqual(from.Interface(), reflect.ValueOf(applied).Field(i).Interface()) {
				t.Fatalf("the other document has the same %s, so the row tests nothing", name)
			}
			to.Set(from)
			err := checkDelegated(applied, next, "ci", delegatedNow)
			changed := err != nil && strings.Contains(err.Error(), "not the delegation's to change")
			switch mayChange := name == "Accounts" || name == "Version" || name == "Previous" || name == "ConfirmBy"; {
			case mayChange && changed:
				t.Errorf("a delegate may change %s, and checkDelegated says it cannot: %v", name, err)
			case !mayChange && !changed:
				t.Errorf("a delegate changed %s, and checkDelegated = %v; want a refusal that it cannot", name, err)
			}
		})
	}
}

func delegatedPair(t *testing.T, nextNamespace string, trusted []int, signers ...int) (applied, next Parsed) {
	t.Helper()
	g := delegatedApplied()
	ver, _ := verify(t, NamespaceGrants, grantsBytes(t, g))
	applied, err := Parse(ver)
	if err != nil {
		t.Fatalf("Parse of the applied document: %v", err)
	}
	g.Accounts = put(g.Accounts, "deploy", Account{Bounded: mustAccount(&g, "deploy").Bounded})
	g.Version++
	keys := func(seeds []int) []ssh.Signer {
		var out []ssh.Signer
		for _, n := range seeds {
			s, err := ssh.NewSignerFromKey(testSeed(n))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	var pubs []ssh.PublicKey
	for _, s := range keys(trusted) {
		pubs = append(pubs, s.PublicKey())
	}
	next, err = Parse(verifyBy(t, nextNamespace, grantsBytes(t, g), pubs, keys(signers)...))
	if err != nil {
		t.Fatalf("Parse of the next document: %v", err)
	}
	return applied, next
}

func TestSigningDelegationNamesTheDelegationFromTheKeysThatSigned(t *testing.T) {
	for _, row := range []struct {
		name      string
		namespace string
		trusted   []int
		signers   []int
		want      string
		via       string
	}{
		{"the quorum of ci", NamespaceGrantsDelegated, []int{8, 9}, []int{8, 9}, "ci", ""},
		{"1 key of a quorum of 2", NamespaceGrantsDelegated, []int{8, 9}, []int{8}, "", "its quorum is 2"},
		{"a key of ci and a key of certs", NamespaceGrantsDelegated, []int{8, 30}, []int{8, 30}, "", "2 delegations"},
		{"a key that is no delegate's, beside a key of ci", NamespaceGrantsDelegated, []int{8, 9, 77}, []int{8, 77}, "", "no key of any delegation"},
		{"an owner document, signed by keys that are ci's", NamespaceGrants, []int{8, 9}, []int{8, 9}, "", "no delegation signs it"},
	} {
		t.Run(row.name, func(t *testing.T) {
			applied, next := delegatedPair(t, row.namespace, row.trusted, row.signers...)
			id, err := SigningDelegation(applied.Current(), next)
			switch {
			case row.want != "" && (err != nil || id != row.want):
				t.Errorf("SigningDelegation = %q, %v; want %q", id, err, row.want)
			case row.want == "" && (!errors.Is(err, ErrInvalid) || id != "" || !strings.Contains(err.Error(), row.via)):
				t.Errorf("SigningDelegation = %q, %v; want ErrInvalid with %q", id, err, row.via)
			}
		})
	}
}

func TestDelegateCheckStaysWithinItsShareOfTheMemoryApplyHasToSpare(t *testing.T) {
	const budget = 8 << 20
	applied, _ := rsaMaxGrants(t)
	next := applied
	a := mustAccount(&next, "a200")
	a.RoutinePrincipals = NewList(items(a.RoutinePrincipals)[1:]...)
	next.Accounts = put(next.Accounts, "a200", a)
	next.Version++
	d, _ := applied.Delegations.Get("d00")
	signers := make([]ssh.PublicKey, 0, d.Keys.Len())
	for _, line := range d.Keys.All() {
		k, err := names.KeyLine(line)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, k)
	}
	signers = signers[:d.Quorum]

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	id, err := signingDelegation(applied, signers)
	if err == nil {
		err = checkDelegated(applied, next, id, delegatedNow)
	}
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("the delegate's check on the largest pair = %v", err)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("the delegate's check on the largest legal pair allocated %d KiB (race detector: %v)", allocated>>10, raceDetector)
	if allocated > budget {
		t.Errorf("the delegate's check allocated %d bytes on the largest legal pair, over %d", allocated, budget)
	}
}

func TestSameRefusesAKindItDoesNotKnow(t *testing.T) {
	if same(reflect.ValueOf(1.5), reflect.ValueOf(1.5)) {
		t.Error("same compared 2 floats as equal, and the walk has no case for them")
	}
}
