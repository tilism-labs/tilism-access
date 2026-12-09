package tie

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// routineCA is the CA that a bounded line names for the routine CA, and no delegation may have it as its ID, so a line
// of any other CA is a delegation's.
const routineCA = "routine"

type tieField struct {
	name string
	same bool
}

func firstUntied(fields []tieField) (string, bool) {
	for _, f := range fields {
		if !f.same {
			return f.name, true
		}
	}
	return "", false
}

// quote is a name of the bundle as it may stand in an error: quoted and clipped, since a bundle is not yet trusted.
func quote(s string) string { return canon.Quote([]byte(s)) }

// untied is the refusal of a bundle that is not the policy's. An arg that is text of the bundle goes through [quote].
func untied(format string, args ...any) error {
	return fmt.Errorf("%w: a bundle's %s", ErrShape, fmt.Sprintf(format, args...))
}

// wantBreakGlassAccount is the break_glass_account that the compile gives a document for host: the owner's account of a
// host that has a root account, when the policy has emergency keys, and none otherwise.
func wantBreakGlassAccount(doc policydoc.Doc, host policydoc.Host) string {
	if doc.BreakGlass.Len() == 0 {
		return ""
	}
	return host.OwnerAccount()
}

// tieDelegations holds each delegation of g to be a delegation of the policy that covers g's server, written for that
// server alone. Without it, a delegation that the policy never gave, or gave for another server, would be signed under
// the owner's approval of this server's name.
func tieDelegations(doc policydoc.Doc, g bundle.Grants) error {
	for e := range g.Delegations.All() {
		want, ok := doc.Delegations.Get(e.Name)
		if !ok {
			return untied("delegation %s is no delegation of the policy", quote(e.Name))
		}
		if !doc.CoversHost(want.Scope.Hosts, g.Server) {
			return untied("delegation %s is a delegation of the policy that does not cover server %s", quote(e.Name), quote(g.Server))
		}
		have := e.Value
		if name, bad := firstUntied([]tieField{
			{"keys", sameSet(values(have.Keys), values(want.Keys))},
			{"quorum", have.Quorum == want.Quorum},
			{"expires", have.Expires == want.Expires},
			{"kinds", sameSet(values(have.Scope.Kinds), values(want.Scope.Kinds))},
			{"accounts", sameSet(values(have.Scope.Accounts), values(want.Scope.Accounts))},
			{"hosts", have.Scope.Hosts.Len() == 1 && have.Scope.Hosts.At(0) == g.Server},
		}); bad {
			return untied("delegation %s has %s that are not the policy's", quote(e.Name), name)
		}
	}
	return nil
}

// tieRoles holds each role of g to be a role of the policy in the version that host uses, its own where its host object
// has one and the global role otherwise, and to be [reached].
func tieRoles(doc policydoc.Doc, host policydoc.Host, g bundle.Grants) error {
	version := map[string]policydoc.Role{}
	for r := range doc.RolesOn(host) {
		version[r.Name] = r.Value
	}
	for e := range g.Roles.All() {
		want, ok := version[e.Name]
		if !ok {
			return untied("role %s is no role of the policy", quote(e.Name))
		}
		have := e.Value
		if name, bad := firstUntied([]tieField{
			{"account", have.Account == want.Account},
			{"groups", sameSet(values(have.Groups), values(want.Groups))},
			{"sudo", sameSet(values(have.Sudo), values(want.Sudo))},
			{"sudo_as", sameSudoAs(have.SudoAs, want.SudoAs)},
		}); bad {
			return untied("role %s has %s that are not the policy's for server %s", quote(e.Name), name, quote(g.Server))
		}
		if !reached(g, have.Account) {
			return untied("role %s is for account %s, which no account or delegation of the bundle reaches", quote(e.Name), quote(have.Account))
		}
	}
	return nil
}

// reached is whether account is one of g's accounts or in the accounts of a delegation of g. A role that nothing
// reaches would make a host create an account that no change the owner sees explains.
func reached(g bundle.Grants, account string) bool {
	if _, ok := g.Accounts.Get(account); ok {
		return true
	}
	for d := range g.Delegations.All() {
		if canon.ListHas(d.Value.Scope.Accounts, account) {
			return true
		}
	}
	return false
}

func sameSudoAs(a, b canon.Entries[canon.List[string]]) bool {
	if a.Len() != b.Len() {
		return false
	}
	for e := range a.All() {
		other, ok := b.Get(e.Name)
		if !ok || !sameSet(values(e.Value), values(other)) {
			return false
		}
	}
	return true
}

func tieAgents(doc policydoc.Doc, g bundle.Grants) error {
	for e := range g.Agents.All() {
		want, ok := doc.Agents.Get(e.Name)
		if !ok {
			return untied("agent %s is no agent of the policy", quote(e.Name))
		}
		if e.Value.Keys.Len() != 1 || e.Value.Keys.At(0) != want.Key {
			return untied("agent %s does not have the policy's key for it, as its 1 key", quote(e.Name))
		}
	}
	return nil
}

// tieLines holds each bounded line of g that a delegation's CA signs for to a command that the policy's delegation allows,
// since the host holds the delegate to its commands only through its lines. A line of a CA that is no delegation of the
// policy is refused.
func tieLines(doc policydoc.Doc, g bundle.Grants) error {
	for a := range g.Accounts.All() {
		for _, l := range a.Value.Bounded.All() {
			if l.CA == routineCA {
				continue
			}
			want, ok := doc.Delegations.Get(l.CA)
			if !ok {
				return untied("account %s has a line of %s, which is no delegation of the policy", quote(a.Name), quote(l.CA))
			}
			if want.Scope.Commands.Len() > 0 && !canon.ListHas(want.Scope.Commands, l.Command) {
				return untied("account %s has a line of delegation %s with the command %s, which the policy's delegation does not allow", quote(a.Name), quote(l.CA), quote(l.Command))
			}
		}
	}
	return nil
}

// sameSet reports whether a and b hold the same items, whatever their order and repeats, since the compile writes each
// list of a set sorted and with no repeat.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Compact(slices.Sorted(slices.Values(a))), slices.Compact(slices.Sorted(slices.Values(b))))
}

// sameKeys reports whether the key lines a and b hold the same keys as sets, each by its wire form, so a comment does
// not tell 2 lines apart. A line that is not exactly 1 key ties with nothing.
func sameKeys(a, b []string) bool {
	ea, okA := wireForms(a)
	eb, okB := wireForms(b)
	return okA && okB && sameSet(ea, eb)
}

func wireForms(lines []string) ([]string, bool) {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		k, err := names.KeyLine(l)
		if err != nil {
			return nil, false
		}
		out = append(out, string(k.Marshal()))
	}
	return out, true
}

func values[T any](l canon.List[T]) []T { return mapValues(l, func(v T) T { return v }) }

func mapValues[T, U any](l canon.List[T], f func(T) U) []U {
	out := make([]U, 0, l.Len())
	for _, v := range l.All() {
		out = append(out, f(v))
	}
	return out
}
