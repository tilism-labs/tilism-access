package names

import (
	"strings"
	"testing"
)

func TestReservedHoldsTheNamesThatNoAccountMayTakeAndNotRoot(t *testing.T) {
	for name, want := range map[string]bool{"operator": true, "root": false} {
		if got := Reserved(name); got != want {
			t.Errorf("Reserved(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNamesRootReachingFindsWhatReachesRoot(t *testing.T) {
	chain := []Role{
		{Name: "r-a", Account: "a", RunsAs: []string{"b"}},
		{Name: "r-b", Account: "b", RunsAs: []string{"c"}},
		{Name: "r-c", Account: "c", Sudo: true},
	}
	for _, row := range []struct {
		name    string
		seeds   []Seed
		roles   []Role
		account string
		want    string
	}{
		{"root", nil, nil, "root", "it is root"},
		{"toor", nil, nil, "toor", "uid 0"},
		{"a seed", []Seed{{Account: "admin", Reason: "it is the root account"}}, nil, "admin", "root account"},
		{"the account of a role with sudo", nil, chain, "c", `role "r-c" has sudo`},
		{"an account that runs as one that has sudo", nil, chain, "b", `runs commands as "c"`},
		{"an account 2 steps from sudo, listed before them", nil, chain, "a", `runs commands as "b"`},
		{"an account that runs as a seed", []Seed{{Account: "admin", Reason: "it is the root account"}}, []Role{{Name: "r", Account: "ops", RunsAs: []string{"admin"}}}, "ops", `runs commands as "admin"`},
		{"an account that runs as one that does not reach root", nil, []Role{{Name: "r", Account: "ops", RunsAs: []string{"postgres"}}}, "ops", ""},
		{"an account with no role", nil, chain, "logs", ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			why, reaches := RootReaching(row.seeds, row.roles)[row.account]
			if reaches != (row.want != "") || !strings.Contains(why, row.want) {
				t.Errorf("RootReaching[%q] = %q, %v; want a reason with %q", row.account, why, reaches, row.want)
			}
		})
	}
}

func TestValidDelegationRefusesWhatAnIDMayNotBe(t *testing.T) {
	for _, row := range []struct {
		name string
		fn   func(string) bool
		in   string
		want bool
	}{
		{"an ID", ValidDelegationID, "ci-2", true},
		{"an ID that starts with an underscore", ValidDelegationID, "_a", false},
		{"the routine CA is an ID in a revocation record's role", ValidDelegationID, "routine", true},
		{"a delegation", ValidDelegation, "ci-2", true},
		{"a delegation called routine", ValidDelegation, "routine", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := row.fn(row.in); got != row.want {
				t.Errorf("got %v; want %v", got, row.want)
			}
		})
	}
}
