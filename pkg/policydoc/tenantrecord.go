package policydoc

import (
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// CheckTenantRecord holds the verified revocation record p to the role rules and the quorum of [bundle.CheckTenantRecord],
// by the keys of d, and its record, verdicts and errors are that function's. The coordinator calls it to decide whether it
// may store a tenant's record.
func CheckTenantRecord(d Doc, p bundle.Parsed) (bundle.Record, error) {
	return bundle.CheckTenantRecord(roleKeys(d), p)
}

// CheckPolicyRecord is [CheckTenantRecord] for a record of any scope of d's tenant. The routine CA calls it to admit the
// records that an ask reads, and [Revoke] then applies each to the ask's host.
func CheckPolicyRecord(d Doc, p bundle.Parsed) (bundle.Record, error) {
	return bundle.CheckPolicyRecord(roleKeys(d), p)
}

// CheckStoredRecord is [CheckPolicyRecord] for a copy of a record that a store kept, judged from st's bytes and signers
// with no verify. It relies on a contract it cannot check: st.Signers verified over st's bytes in st.Namespace when the
// copy was stored, and a store that cannot vouch for that uses the gate. A copy that does not load or hash to st.ID
// wraps [bundle.ErrUnloadable].
func CheckStoredRecord(d Doc, st bundle.Stored) (bundle.Record, error) {
	return bundle.CheckStoredRecord(roleKeys(d), st)
}

// Bases reads footprints under d, by the projection that [CheckPolicyRecord] judges with. A store that keeps a refused
// record judges it again under a later head only when that head's Bases gives its footprint another basis, since an
// equal basis means the head refuses it again.
func Bases(d Doc) *bundle.Bases {
	return bundle.NewBases(roleKeys(d))
}

// RecordKeys returns the keys of d that may sign a revocation record in namespace, so the CA trusts no key that admission
// would refuse. ok is false for a namespace that is not one of the 4 of a revocation record.
func RecordKeys(d Doc, namespace string) ([]ssh.PublicKey, bool) {
	if !slices.Contains(bundle.RecordNamespaces(), namespace) {
		return nil, false
	}
	return bundle.NamespaceKeys(roleKeys(d), namespace)
}

// SignersOfRole is the keys of keys that are keys of role in d's projection, in ascending order of key blob and each
// once, however keys repeats them. A role that d lacks has none.
func SignersOfRole(d Doc, role string, keys []ssh.PublicKey) []ssh.PublicKey {
	signed := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k != nil { // a nil key is no signature, and bundle's blob of it matches no key either
			signed[string(k.Marshal())] = true
		}
	}
	var out []ssh.PublicKey
	for _, k := range bundle.RoleKeys(roleKeys(d), role) {
		if signed[string(k.Marshal())] {
			out = append(out, k)
		}
	}
	return out
}

// Revoke returns what the active entries of recs, which [CheckPolicyRecord] accepted, revoke on server, as on a host of that
// server. now is the caller's high-water mark of the time, never a wall clock that may run ahead, which would end entries
// early. The projection holds no accounts, so a host still needs admin_threshold for entries on its admin principals and
// enforces that itself.
func Revoke(d Doc, server string, recs []bundle.Record, now time.Time) bundle.Revoked {
	g := roleKeys(d)
	g.Server = server
	return bundle.Revoke(g, recs, now)
}

// roleKeys is a projection and not a grants document, so it stays here, where the rule from a policy document to a
// role's keys is held, and no caller can render from it.
func roleKeys(d Doc) bundle.Grants {
	return bundle.Grants{
		Tenant:         d.Tenant,
		AdminKeys:      fieldKeys(d.AdminKeys.All(), func(k AdminKey) string { return k.Key }),
		AdminThreshold: d.AdminThreshold,
		ReadKeys:       fieldKeys(d.ReadKeys.All(), func(k ReadKey) string { return k.Key }),
		RoutineCA:      d.RoutineCA,
		NarrowingKey:   d.NarrowingKey,
		BreakGlass:     d.BreakGlass,
		Agents: mapEntries(d.Agents, func(a Agent) bundle.Agent {
			return bundle.Agent{Keys: bundle.NewList(a.Key)}
		}),
		Delegations: mapEntries(d.Delegations, func(del Delegation) bundle.Delegation {
			return bundle.Delegation{Keys: del.Keys, Scope: bundle.DelegationScope{Kinds: del.Scope.Kinds}}
		}),
	}
}

func fieldKeys[T any](seq iter.Seq2[int, T], line func(T) string) bundle.List[string] {
	var out []string
	for _, item := range seq {
		out = append(out, line(item))
	}
	return bundle.NewList(out...)
}

func mapEntries[A, B any](e Entries[A], f func(A) B) bundle.Entries[B] {
	pairs := make([]bundle.Entry[B], 0, e.Len())
	for p := range e.All() {
		pairs = append(pairs, bundle.Entry[B]{Name: p.Name, Value: f(p.Value)})
	}
	out, _ := bundle.NewEntries(pairs...)
	return out
}
