//go:build unix

package cmd

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func TestTheAppliedReportListsTheUserDatabaseOrSaysWhyItCannot(t *testing.T) {
	for _, c := range []struct {
		name     string
		err      error
		hang     bool
		wantCap  bool
		want     []string
		wantCut  bool
		wantNote string
	}{
		{"a database that reads", nil, false, true, []string{"web"}, false, ""},
		{"a database that can't be read", errors.New("getent passwd: exit status 1"), false, false, nil, false, "does not list the server's own accounts"},
		{"a database that does not answer", nil, true, true, nil, true, "did not answer within"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.users, r.usersErr, r.usersHang, r.usersBound = []string{"web", "root"}, c.err, c.hang, 10*time.Millisecond
			r.enrolled(testTenant)
			got, err := r.applied()
			must(t, err)
			var accounts []string
			for _, a := range got.ServerAccounts.All() {
				accounts = append(accounts, a)
			}
			if hasCap := canon.ListHas(got.Caps, hostreport.CapServerAccounts); hasCap != c.wantCap || !slices.Equal(accounts, c.want) || got.ServerAccountsCut != c.wantCut {
				t.Errorf("cap %v, server_accounts %q and cut %v; want cap %v, %q and cut %v", hasCap, accounts, got.ServerAccountsCut, c.wantCap, c.want, c.wantCut)
			}
			if errOut := r.errOut.String(); (c.wantNote == "" && strings.Contains(errOut, "server's own accounts")) || !strings.Contains(errOut, c.wantNote) {
				t.Errorf("standard error %q; want a note with %q", errOut, c.wantNote)
			}
		})
	}
}
