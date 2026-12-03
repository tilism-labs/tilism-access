package publish

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// appliedReports are the latest verified applied-state reports that [Publisher.chainHeads] read, by server, of any age. A
// server whose report could not be read or did not verify is absent.
type appliedReports map[string]hostreport.AppliedReport

// ownership is what a server's report says about whether an account is the server's own, one that the host service did not
// create. A host renders no routine line for such an account, so a routine grant on it gives the agent nothing there.
type ownership struct {
	own    bool
	unsure string
}

// accountOwnership reads reports[server] for account. The report can't tell when there is none, when its host lacks
// [hostreport.CapServerAccounts], or when the host cut the list and the account is in neither that list nor
// `routine_accounts`.
func accountOwnership(reports appliedReports, server, account string) ownership {
	report, ok := reports[server]
	switch {
	case !ok:
		return ownership{unsure: "the host has no applied-state report that this device could verify"}
	case !canon.ListHas(report.Caps, hostreport.CapServerAccounts):
		return ownership{unsure: "the host's report does not list the server's own accounts"}
	case canon.ListHas(report.ServerAccounts, account):
		return ownership{own: true}
	case report.ServerAccountsCut && !canon.ListHas(report.RoutineAccounts, account):
		return ownership{unsure: "the host's report may leave some of the server's own accounts out, and this is not one that it lists"}
	}
	return ownership{}
}

// checkServerAccounts refuses, before anything is signed, a routine grant on an account that the server already had, and
// warns on to for what is not a refusal. A publish that adds no grant is never blocked, because [holdsRoutineGrant] never
// refuses a grant the head holds.
func checkServerAccounts(to io.Writer, head policydoc.Doc, r overCompiled) error {
	refusals, warnings := serverAccountFindings(head, r.out.Doc, r.reports)
	if len(refusals) > 0 {
		return fmt.Errorf("nothing was signed, because %s", strings.Join(refusals, " "))
	}
	for _, warning := range warnings {
		say(to, "Warning: %s\n", warning)
	}
	return nil
}

// serverAccountFindings refuses each routine grant of doc that the head lacks and whose account every server that it covers
// lists as its own. A grant that the head holds, or that only some servers list, only warns, so that a removal or a recovery
// can go on.
func serverAccountFindings(head, doc policydoc.Doc, reports appliedReports) (refusals, warnings []string) {
	for _, g := range doc.Grants.All() {
		role, ok := doc.Roles.Get(g.As)
		if g.Kind() != policydoc.RoutineGrant || !ok {
			continue
		}
		var ownOn []string
		covered := 0
		unsure := map[string][]string{}
		for host := range doc.Hosts.All() {
			if !policydoc.MatchHost(g.On, host.Name, host.Value) {
				continue
			}
			covered++
			switch o := accountOwnership(reports, host.Name, role.Account); {
			case o.unsure != "":
				unsure[o.unsure] = append(unsure[o.unsure], host.Name)
			case o.own:
				ownOn = append(ownOn, host.Name)
			}
		}
		named := fmt.Sprintf("the grant {who: %s, as: %s, on: %s} gives the account %q", g.Who, g.As, g.On, role.Account)
		switch {
		case len(ownOn) > 0 && len(ownOn) == covered && !holdsRoutineGrant(head, g):
			refusals = append(refusals, fmt.Sprintf("%s, which is the server's own account on %s, and Tilism Access does not manage it, so the agent would get nothing from it. "+
				"Wait for a newer report if the account is gone, give the role an account that Tilism Access creates, or take the grant out.", named, withReportTimes(reports, ownOn)))
		case len(ownOn) > 0:
			warnings = append(warnings, fmt.Sprintf("%s, which is the server's own account on %s, so it renders nothing there and the agent gets nothing from it.", named, strings.Join(ownOn, ", ")))
		}
		for _, why := range slices.Sorted(maps.Keys(unsure)) {
			warnings = append(warnings, fmt.Sprintf("%s, and this device can't tell whether it is the server's own account on %s, which Tilism Access does not manage, because %s.",
				named, strings.Join(unsure[why], ", "), why))
		}
	}
	return refusals, warnings
}

func holdsRoutineGrant(head policydoc.Doc, g policydoc.Grant) bool {
	for _, held := range head.Grants.All() {
		if held.Kind() == policydoc.RoutineGrant && held.Who == g.Who && held.As == g.As && held.On == g.On {
			return true
		}
	}
	return false
}

func withReportTimes(reports appliedReports, servers []string) string {
	words := make([]string, len(servers))
	for i, server := range servers {
		words[i] = fmt.Sprintf("%s (report ts %d)", server, reports[server].TS)
	}
	return strings.Join(words, ", ")
}
