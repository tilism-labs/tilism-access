package bundle

import (
	"slices"
	"testing"
	"time"
)

func TestRoutinePrincipalsAtFollowsTheDelegationsClock(t *testing.T) {
	const expires = 4_000_000_000
	routine, delegated := RoutinePrincipal{"deploy@s2", 0}, RoutinePrincipal{"ci-job@s2", expires}
	otherDelegation := func(g *Grants, end int64) {
		d, _ := g.Delegations.Get("ci")
		d.Expires = end
		g.Delegations = put(g.Delegations, "other", d)
		a := mustAccount(g, "deploy")
		a.Delegated = ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2")}, Entry[List[string]]{Name: "other", Value: NewList("ci-job@s2")})
		g.Accounts = put(g.Accounts, "deploy", a)
	}
	for _, row := range []struct {
		name    string
		edit    func(g *Grants)
		account string
		at      int64
		want    []RoutinePrincipal
	}{
		{"a delegation that has not expired, whose principal ends with it", func(*Grants) {}, "", expires - 1, []RoutinePrincipal{routine, delegated}},
		{"a lapsed delegation takes back its principals", func(*Grants) {}, "", expires + 1, []RoutinePrincipal{routine}},
		{"the second a delegation expires", func(*Grants) {}, "", expires, []RoutinePrincipal{routine}},
		{"a renewed delegation keeps its principals, and they end with the renewal", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Expires = expires + 1_000_000
			g.Delegations = put(g.Delegations, "ci", d)
		}, "", expires + 1, []RoutinePrincipal{routine, {"ci-job@s2", expires + 1_000_000}}},
		{"a delegation that the document no longer holds", func(g *Grants) { g.Delegations = dropEntry(g.Delegations, "ci") }, "", expires - 1, []RoutinePrincipal{routine}},
		{"a delegation that outlives the document ends with the document", func(g *Grants) { g.Expires = expires - 100 }, "", expires - 1000, []RoutinePrincipal{routine, {"ci-job@s2", expires - 100}}},
		{"a principal that is routine and delegated is the owner's, with no end", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{
				RoutinePrincipals: NewList("deploy@s2", "ci-job@s2"),
				Delegated:         ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2")}),
			})
		}, "", expires - 1, []RoutinePrincipal{routine, {"ci-job@s2", 0}}},
		{"a principal of 2 delegations ends with the later one", func(g *Grants) { otherDelegation(g, expires+500) }, "", expires - 1, []RoutinePrincipal{routine, {"ci-job@s2", expires + 500}}},
		{"a principal of 2 delegations keeps the later end when the second ends sooner", func(g *Grants) { otherDelegation(g, expires-500) }, "", expires - 1000, []RoutinePrincipal{routine, delegated}},
		{"an account that the document does not hold", func(*Grants) {}, "nobody", expires - 1, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := baseGrants()
			g.Expires = 5_000_000_000
			row.edit(&g)
			account := row.account
			if account == "" {
				account = "deploy"
			}
			if got := g.RoutinePrincipalsAt(account, time.Unix(row.at, 0)); !slices.Equal(got, row.want) || (got == nil) != (row.want == nil) {
				t.Errorf("RoutinePrincipalsAt = %v, want %v", got, row.want)
			}
		})
	}
}
