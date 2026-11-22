package rootgroups

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/names"
)

func TestReachesFindsTheGroupsThatReachRootOnTheFamily(t *testing.T) {
	for _, row := range []struct {
		name   string
		family Family
		group  string
		want   bool
	}{
		{"docker on linux", Linux, "docker", true},
		{"adm reads logs and does not reach root", Linux, "adm", false},
		{"operator on freebsd", FreeBSD, "operator", true},
		{"docker is no group of freebsd", FreeBSD, "docker", false},
		{"a linux group on an unknown family", Unknown, "docker", true},
		{"a freebsd group on a family with no list", "plan9", "operator", true},
		{"adm on an unknown family", Unknown, "adm", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := Reaches(row.family, row.group); got != row.want {
				t.Errorf("Reaches(%q, %q) = %v; want %v", row.family, row.group, got, row.want)
			}
		})
	}
}

func TestNewlyRefusedSparesThePairsThatAreApplied(t *testing.T) {
	docker := Pair{"deploy", "docker"}
	for _, row := range []struct {
		name            string
		applied, wanted []Pair
		want            Pair
	}{
		{"a new pair in a root group", nil, []Pair{{"deploy", "adm"}, docker}, docker},
		{"the same group for another account", []Pair{docker}, []Pair{{"ops", "docker"}}, Pair{"ops", "docker"}},
		{"a pair that is applied", []Pair{docker}, []Pair{docker}, Pair{}},
		{"a new pair that does not reach root", nil, []Pair{{"deploy", "adm"}}, Pair{}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, refused := NewlyRefused(Linux, row.applied, row.wanted)
			if got != row.want || refused != (row.want != Pair{}) {
				t.Errorf("NewlyRefused = %v, %v; want %v", got, refused, row.want)
			}
		})
	}
}

func TestSeedsMakeAnAccountInARootGroupReachRoot(t *testing.T) {
	roles := []names.Role{{Name: "ci", Account: "ci", RunsAs: []string{"deploy"}}}
	for _, row := range []struct {
		name   string
		family Family
		pair   Pair
		want   []string
	}{
		{"deploy in docker", Linux, Pair{"deploy", "docker"}, []string{"deploy", "ci"}},
		{"deploy in adm", Linux, Pair{"deploy", "adm"}, nil},
		{"deploy in a linux group on a freebsd host", FreeBSD, Pair{"deploy", "docker"}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			reach := names.RootReaching(Seeds(row.family, []Pair{row.pair}), roles)
			for _, account := range []string{"deploy", "ci"} {
				want := slices.Contains(row.want, account)
				if _, got := reach[account]; got != want {
					t.Errorf("%q reaches root = %v; want %v", account, got, want)
				}
			}
		})
	}
}
