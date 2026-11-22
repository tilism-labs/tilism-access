// Package rootreach decides whether an account that already exists on a host reaches root by the host's own state, to
// keep it away from a vendor-operated routine CA. A source it cannot read fully counts as a way into root for every
// account it could reach.
package rootreach

import (
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

type facts struct {
	// Family is the OS family whose list of root-reaching groups judges the account. One with no list is judged by every
	// family's.
	Family     rootgroups.Family
	UID        string
	Groups     []string
	GIDs       []string
	ListedGIDs map[string]string
	UID0       map[string]bool
	SudoL      string
	// Allowed is what the account's signed role grants through sudo: the commands it may run as each user. A sudo rule that
	// is exactly this is the role's own and is not a way into root.
	Allowed  map[string][]string
	GroupGID map[string]string
	Doas     []doasRule
	// Changes is how the account can change a path that root runs or write a runtime's socket, or "". RunsAs maps each
	// account that a unit or crontab line runs a path as, which the account can change, to its source.
	Changes string
	RunsAs  map[string]string
}

// why is the first way that the account reaches root by itself, in the words of a [names.Seed]'s reason, or "" when it
// has none. A way through another account is an edge for names.RootReaching.
func why(user string, f facts) string {
	if f.UID == "0" || f.UID0[user] {
		return "it has uid 0"
	}
	if why := groupWhy(f); why != "" {
		return why
	}
	for _, l := range lines(f.SudoL) {
		if why := ruleWhy(strings.TrimSpace(l), f); why != "" {
			return why
		}
	}
	if why := doasWhy(f); why != "" {
		return why
	}
	return f.Changes
}

func groupWhy(f facts) string {
	for _, g := range f.Groups {
		if rootgroups.Reaches(f.Family, g) {
			return "it is in group " + canon.Quote([]byte(g)) + ", which reaches root"
		}
	}
	for _, gid := range f.GIDs {
		if listed, ok := f.ListedGIDs[gid]; ok {
			return "it is in a group that has the gid of " + listed + ", which reaches root"
		}
	}
	return ""
}

// isRoot is whether an identity that a unit, a crontab or a rule names is root: root, an account with uid 0 (toor), or
// uid 0 by number, as "0" or as sudo's "#0".
func isRoot(id string, uid0 map[string]bool) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "#"))
	return id == "root" || uid0[id] || (err == nil && n == 0)
}

// reachesAsGroup is whether running as the group reaches root: it reaches root by name or gid (groupReaches), or it is
// not known.
func reachesAsGroup(group string, f facts) bool {
	gid, ok := f.GroupGID[group]
	return group == "ALL" || !ok || groupReaches(f, group, gid)
}

// groupReaches is whether the group of name and gid, "" for a group the host lacks, reaches root: it has gid 0 or the gid
// of a group of the family's list, whatever its name, or its name is on the list.
func groupReaches(f facts, name, gid string) bool {
	_, listed := f.ListedGIDs[gid]
	return gid == "0" || listed || rootgroups.Reaches(f.Family, name)
}

// ruleWhy is "" for a line that is not a rule and for a rule that is exactly a role grant, and otherwise the reason. A
// run-as user that is root, uid 0, ALL or not granted to the role makes the rule a way in, and so does a command that the
// role's grant for that user lacks.
func ruleWhy(l string, f facts) string {
	users, groups, isRule := splitRunAs(l)
	if !isRule {
		return ""
	}
	rule := "it has the sudo rule " + canon.Quote([]byte(l))
	for _, u := range users {
		granted, ok := f.Allowed[u]
		if u == "ALL" || isRoot(u, f.UID0) || !ok {
			return rule
		}
		for _, c := range ruleCommands(l) {
			if !slices.Contains(granted, c) {
				return rule + ", which is broader than its role's grant"
			}
		}
	}
	for _, g := range groups {
		if reachesAsGroup(g, f) {
			return rule + ", which runs as group " + canon.Quote([]byte(g))
		}
	}
	if len(users) == 0 {
		// a signed role grants commands as users and never as groups, so a rule with no user is the host's own
		return rule + ", which names no run-as user"
	}
	return ""
}

func lines(s string) []string { return strings.Split(s, "\n") }
