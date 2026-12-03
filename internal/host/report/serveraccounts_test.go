package report

import (
	"fmt"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func accountNames(n, width int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("a%0*d", width-1, i)
	}
	return out
}

func serverAccounts(r hostreport.AppliedReport) []string {
	var out []string
	for _, a := range r.ServerAccounts.All() {
		out = append(out, a)
	}
	return out
}

func TestTheReportListsTheServersOwnAccountsAndSaysWhenTheListIsCut(t *testing.T) {
	createdDeploy := func(name string) bool { return name == "deploy" }
	highestFirst := accountNames(65, 8)
	slices.Reverse(highestFirst)
	for _, row := range []struct {
		name    string
		in      *ServerAccounts
		wantCap bool
		want    []string
		wantCut bool
	}{
		{"a database that could not be read", nil, false, nil, false},
		{"none", &ServerAccounts{Created: createdDeploy}, true, nil, false},
		{"a few, sorted", &ServerAccounts{Listed: []string{"web", "backup", "ci"}, Created: createdDeploy}, true, []string{"backup", "ci", "web"}, false},
		{"root", &ServerAccounts{Listed: []string{"root", "web"}, Created: createdDeploy}, true, []string{"web"}, false},
		{"an account that Tilism Access made", &ServerAccounts{Listed: []string{"deploy", "web"}, Created: createdDeploy}, true, []string{"web"}, false},
		{"a name that is not an account name", &ServerAccounts{Listed: []string{"Web", "web"}, Created: createdDeploy}, true, []string{"web"}, false},
		{"65 accounts, highest first", &ServerAccounts{Listed: highestFirst, Created: createdDeploy}, true, accountNames(64, 8), true},
		{"a source that can't be listed", &ServerAccounts{Unlisted: true, Created: createdDeploy}, true, nil, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := baseApplied(t)
			in.ServerAccounts = row.in
			raw, err := BuildApplied(in, testNonce, 1_700_000_100)
			if err != nil {
				t.Fatalf("BuildApplied: %v", err)
			}
			r, err := hostreport.DecodeApplied(raw)
			if err != nil {
				t.Fatal(err)
			}
			got := serverAccounts(r)
			if hasCap := canon.ListHas(r.Caps, hostreport.CapServerAccounts); hasCap != row.wantCap || !slices.Equal(got, row.want) || r.ServerAccountsCut != row.wantCut {
				t.Errorf("cap %v, server_accounts %q, cut %v; want cap %v, %q, cut %v", hasCap, got, r.ServerAccountsCut, row.wantCap, row.want, row.wantCut)
			}
		})
	}
}
