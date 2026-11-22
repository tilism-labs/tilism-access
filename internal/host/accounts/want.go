// Package accounts makes the host's accounts, group memberships and sudoers drop-ins match the verified grants document's
// roles and root account. It never deletes an account or a group, and takes an account out of a group only when tilism's
// own record says that tilism put it there. A refusal never blocks a revocation.
package accounts

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// ErrFamily is the refusal of a host whose OS has no root-group list.
var ErrFamily = errors.New("accounts: the host's OS has no list of groups that reach root")

type Want struct {
	// Family is the OS family of the host, from its own root-owned facts and never from a document.
	Family rootgroups.Family
	// Accounts is what each role account is to have. Roles that share an account are merged, because the account has
	// 1 drop-in.
	Accounts map[string]Access
	// RootAccount is the account that root access goes through, or "" on a host that logs root in directly.
	RootAccount string
}

type Access struct {
	Groups []string
	Sudo   []string
	SudoAs map[string][]string
}

// CheckFamily is ErrFamily for a family that rootgroups has no list for, because the groups that reach root are judged per
// family.
func CheckFamily(family rootgroups.Family) error {
	if _, listed := rootgroups.FamilyOf(string(family)); !listed {
		return fmt.Errorf("%w: %q", ErrFamily, family)
	}
	return nil
}

// NewWant reads the roles and the root account of g. It refuses a family that CheckFamily refuses.
func NewWant(g bundle.Grants, family rootgroups.Family) (Want, error) {
	if err := CheckFamily(family); err != nil {
		return Want{}, err
	}
	w := Want{Family: family, Accounts: map[string]Access{}, RootAccount: g.RootAccount}
	for r := range g.Roles.All() {
		a := w.Accounts[r.Value.Account]
		a.merge(r.Value)
		w.Accounts[r.Value.Account] = a
	}
	return w, nil
}

// Adds is whether w gives anything that prev does not: an account, a group, a sudo command or a root account that prev
// lacks. It compares by account, after the merge of roles, so what w takes away never counts.
func (w Want) Adds(prev Want) bool {
	if w.RootAccount != "" && w.RootAccount != prev.RootAccount {
		return true
	}
	for name, a := range w.Accounts {
		was, ok := prev.Accounts[name]
		if !ok || a.adds(was) {
			return true
		}
	}
	return false
}

func (a Access) adds(was Access) bool {
	lacks := func(have []string) func(string) bool {
		return func(v string) bool { return !slices.Contains(have, v) }
	}
	if slices.ContainsFunc(a.Groups, lacks(was.Groups)) || slices.ContainsFunc(a.Sudo, lacks(was.Sudo)) {
		return true
	}
	for user, commands := range a.SudoAs {
		if slices.ContainsFunc(commands, lacks(was.SudoAs[user])) {
			return true
		}
	}
	return false
}

func (a *Access) merge(r bundle.AccessRole) {
	for _, g := range r.Groups.All() {
		a.Groups = addNew(a.Groups, g)
	}
	for _, c := range r.Sudo.All() {
		a.Sudo = addNew(a.Sudo, c)
	}
	for u := range r.SudoAs.All() {
		for _, c := range u.Value.All() {
			if a.SudoAs == nil {
				a.SudoAs = map[string][]string{}
			}
			a.SudoAs[u.Name] = addNew(a.SudoAs[u.Name], c)
		}
	}
}

func (a Access) commands() []string {
	var out []string
	for _, c := range a.Sudo {
		out = addNew(out, c)
	}
	for _, u := range slices.Sorted(maps.Keys(a.SudoAs)) {
		for _, c := range a.SudoAs[u] {
			out = addNew(out, c)
		}
	}
	return out
}

func (a Access) without(skip map[string]bool) Access {
	if len(skip) == 0 {
		return a
	}
	keep := func(commands []string) []string {
		return slices.DeleteFunc(slices.Clone(commands), func(c string) bool { return skip[c] })
	}
	out := Access{Groups: a.Groups, Sudo: keep(a.Sudo), SudoAs: make(map[string][]string, len(a.SudoAs))}
	for u, cmds := range a.SudoAs {
		out.SudoAs[u] = keep(cmds)
	}
	return out
}

func (w Want) without(verdicts map[string]verdict) Want {
	out := w
	out.Accounts = make(map[string]Access, len(w.Accounts))
	for name, a := range w.Accounts {
		out.Accounts[name] = a.without(verdicts[name].commands)
	}
	return out
}

func addNew(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func (w Want) names() []string {
	names := slices.Collect(maps.Keys(w.Accounts))
	if w.RootAccount != "" {
		names = append(names, w.RootAccount)
	}
	slices.Sort(names)
	return names
}

func (w Want) pairs() []rootgroups.Pair {
	var pairs []rootgroups.Pair
	for _, name := range w.names() {
		pairs = append(pairs, w.pairsOf(name)...)
	}
	return pairs
}

func (w Want) pairsOf(account string) []rootgroups.Pair {
	var pairs []rootgroups.Pair
	for _, g := range w.Accounts[account].Groups {
		pairs = append(pairs, rootgroups.Pair{Account: account, Group: g})
	}
	return pairs
}

// sudoers is the text of the account's drop-in, whose commands find programs by name in securePath, or "" when the
// account gets none.
func (w Want) sudoers(account, securePath string) string {
	if account == w.RootAccount {
		return rootSudoers(account)
	}
	return w.Accounts[account].sudoers(account, securePath)
}

// narrowedSudoers is the account's current drop-in cut down to the commands that the document still wants, or "" when
// none are left. It is never wider than current.
func (w Want) narrowedSudoers(account, current, securePath string) string {
	if account == w.RootAccount {
		if current == rootSudoers(account) {
			return current
		}
		return ""
	}
	return w.Accounts[account].heldBy(account, current, securePath).sudoers(account, securePath)
}
