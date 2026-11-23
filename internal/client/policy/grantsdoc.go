package policy

import (
	"cmp"
	"maps"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type builder struct {
	at          string
	accounts    map[string]account
	roles       map[string]policydoc.Role
	agents      map[string]string
	delegations map[string]policydoc.Delegation
}

type account struct {
	admin, routine map[string]bool
	lines          map[bundle.Line]string
	delegated      map[string]bundle.List[string]
}

func (b *builder) account(name string) account {
	a, ok := b.accounts[name]
	if !ok {
		a = account{admin: map[string]bool{}, routine: map[string]bool{}, lines: map[bundle.Line]string{}, delegated: map[string]bundle.List[string]{}}
		b.accounts[name] = a
	}
	return a
}

func (b *builder) line(account string, l bundle.Line) {
	a := b.account(account)
	if _, seen := a.lines[l]; !seen {
		a.lines[l] = b.at
	}
}

func (c *grantsCompiler) build(server string, h policydoc.Host, ps []piece) (bundle.Grants, *builder, error) {
	b := &builder{accounts: map[string]account{}, roles: map[string]policydoc.Role{}, agents: map[string]string{}, delegations: map[string]policydoc.Delegation{}}
	for _, p := range ps {
		b.at = p.path
		p.add(b)
	}
	d := c.doc
	g := bundle.Grants{
		Tenant: d.Tenant, Server: server, Version: VersionAfter(c.heads, server), Expires: d.Expires,
		AdminKeys:      sortedOf(d.AdminKeys, func(k policydoc.AdminKey) string { return k.Key }),
		AdminThreshold: d.AdminThreshold,
		RecoveryKeys:   bundle.NewList(slices.Compact(slices.Sorted(slices.Values(signer.RecoveryKeys(d))))...),
		ReadKeys:       sortedOf(d.ReadKeys, func(k policydoc.ReadKey) string { return k.Key }),
		RoutineCA:      d.RoutineCA, RoutineCAOperator: d.RoutineCAOperator, NarrowingKey: d.NarrowingKey,
		SyncKeys: sorted(d.SyncKeys), RoutineSyncHours: d.RoutineSyncHours, BreakGlass: sorted(d.BreakGlass),
		RootAccount: h.RootAccount,
	}
	if head, ok := c.heads[server]; ok {
		g.Previous = head.Hash
	}
	// The emergency keys sit on the owner's account of a host that has a root account, and on no account when there are none.
	if d.BreakGlass.Len() > 0 {
		g.BreakGlassAccount = h.OwnerAccount()
	}
	var err error
	g.Agents = entriesFrom(b.agents, &err, func(key string) bundle.Agent { return bundle.Agent{Keys: bundle.NewList(key)} })
	g.Delegations = entriesFrom(b.delegations, &err, func(d policydoc.Delegation) bundle.Delegation {
		return bundle.Delegation{Keys: sorted(d.Keys), Quorum: d.Quorum, Expires: d.Expires,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList(server), Kinds: sorted(d.Scope.Kinds), Accounts: sorted(d.Scope.Accounts)}}
	})
	g.Roles = entriesFrom(b.roles, &err, func(r policydoc.Role) bundle.AccessRole {
		return bundle.AccessRole{Account: r.Account, Groups: sorted(r.Groups), Sudo: sorted(r.Sudo),
			SudoAs: canon.MapEntries(r.SudoAs, func(_ string, l policydoc.List[string]) policydoc.List[string] { return sorted(l) })}
	})
	g.Accounts = entriesFrom(b.accounts, &err, func(a account) bundle.Account {
		lines := slices.SortedFunc(maps.Keys(a.lines), compareLines)
		return bundle.Account{
			AdminPrincipals: setList(a.admin), RoutinePrincipals: setList(a.routine), Bounded: bundle.NewList(lines...),
			Delegated: entriesFrom(a.delegated, &err, func(l bundle.List[string]) bundle.List[string] { return l }),
		}
	})
	return g, b, err
}

func compareLines(a, b bundle.Line) int {
	return cmp.Or(cmp.Compare(a.CA, b.CA), cmp.Compare(a.Principal, b.Principal), cmp.Compare(a.Command, b.Command), cmp.Compare(a.From, b.From))
}

func entriesFrom[S, V any](m map[string]S, errp *error, convert func(S) V) bundle.Entries[V] {
	pairs := make([]bundle.Entry[V], 0, len(m))
	for name, v := range m {
		pairs = append(pairs, bundle.Entry[V]{Name: name, Value: convert(v)})
	}
	e, err := bundle.NewEntries(pairs...)
	if err != nil && *errp == nil {
		*errp = err
	}
	return e
}

func sortedOf[T any](l canon.List[T], str func(T) string) bundle.List[string] {
	var items []string
	for _, v := range l.All() {
		items = append(items, str(v))
	}
	slices.Sort(items)
	return bundle.NewList(slices.Compact(items)...)
}

func sorted(l canon.List[string]) bundle.List[string] {
	return sortedOf(l, func(s string) string { return s })
}

func setList(set map[string]bool) bundle.List[string] {
	return bundle.NewList(slices.Sorted(maps.Keys(set))...)
}

// warnMixes warns at each routine line that forces a command on an account where another login takes no forced command,
// because a certificate can then come in with none and the command is not enforced.
func (c *grantsCompiler) warnMixes(server string, b *builder) {
	for _, name := range slices.Sorted(maps.Keys(b.accounts)) {
		a := b.accounts[name]
		lines := slices.SortedFunc(maps.Keys(a.lines), compareLines)
		open := len(a.routine) > 0 || len(a.delegated) > 0 || slices.ContainsFunc(lines, func(l bundle.Line) bool { return l.CA == routineCA && l.Command == "" })
		for _, l := range lines {
			if open && l.CA == routineCA && l.Command != "" {
				c.warn(a.lines[l], "on host %s, account %s also has a login that forces no command, so the command %s is not enforced there", quote(server), quote(name), quote(l.Command))
			}
		}
	}
}
