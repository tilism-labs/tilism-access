package bundle

import (
	"reflect"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// signingDelegation returns the ID of the delegation that every signer belongs to and whose quorum they meet. Keys are
// compared by their encoding, as the verifier compares them, so a signer that only shares a secret with a delegate key
// is refused.
func signingDelegation(g Grants, signers []ssh.PublicKey) (string, error) {
	owner, err := delegateOwners(g)
	if err != nil {
		return "", err
	}
	id, distinct, err := delegationOf(owner, signers)
	if err != nil {
		return "", err
	}
	d, _ := g.Delegations.Get(id)
	if distinct < d.Quorum {
		return "", refuse(ErrInvalid, "%d signers of delegation %s, and its quorum is %d", distinct, quote([]byte(id)), d.Quorum)
	}
	return id, nil
}

func delegateOwners(g Grants) (map[string]string, error) {
	owner := map[string]string{}
	for e := range g.Delegations.All() {
		for _, line := range e.Value.Keys.All() {
			k, err := names.KeyLine(line)
			if err != nil {
				return nil, err
			}
			owner[string(k.Marshal())] = e.Name
		}
	}
	return owner, nil
}

// delegationOf is refused when a signer belongs to no delegation, or the signers belong to 2. A caller passes at least 1
// signer, or the ID is empty.
func delegationOf(owner map[string]string, signers []ssh.PublicKey) (id string, distinct uint64, err error) {
	seen := map[string]bool{}
	for _, k := range signers {
		secret := string(k.Marshal())
		by, ok := owner[secret]
		switch {
		case !ok:
			return "", 0, refuse(ErrInvalid, "a signer of the document is no key of any delegation")
		case id != "" && by != id:
			return "", 0, refuse(ErrInvalid, "the signers belong to 2 delegations, %s and %s", quote([]byte(id)), quote([]byte(by)))
		}
		id = by
		seen[secret] = true
	}
	return id, uint64(len(seen)), nil
}

// SigningDelegation returns the ID of the 1 delegation of applied whose keys signed next, a delegated grants document. An
// owner document, a key of no delegation, keys of 2 delegations, or fewer distinct keys than the quorum is [ErrInvalid].
// The time is not read, so a lapsed delegation is still named, which is [CheckNext]'s to refuse.
func SigningDelegation(applied Current, next Parsed) (string, error) {
	was, err := applied.appliedGrants()
	if err != nil {
		return "", err
	}
	if next.Kind() != KindGrantsDelegated {
		return "", refuse(ErrInvalid, "%v is not a delegated document, and no delegation signs it", next.Kind())
	}
	return signingDelegation(was, next.Keys())
}

// checkLive refuses a delegation that has lapsed by now, which is apply's time high-water mark and not the host's wall
// clock, so that turning the clock back does not revive a lapsed delegation.
func checkLive(id string, d Delegation, now time.Time) error {
	if now.Unix() >= d.Expires {
		return refuse(ErrInvalid, "delegation %s expired at %d", quote([]byte(id)), d.Expires)
	}
	return nil
}

// checkDelegatedStep reports why next is not a change that delegation id may make to applied: it may change only the
// accounts its scope names, and no field but the accounts, version and previous. Expires is included because bundle
// expiry drops every delegated line on the server, so shortening it would drop the lines of delegations outside its
// scope.
func checkDelegatedStep(applied, next Grants, id string) error {
	d, ok := applied.Delegations.Get(id)
	switch {
	case !ok:
		return refuse(ErrInvalid, "the applied document has no delegation %s", quote([]byte(id)))
	case !d.signsDocuments():
		return refuse(ErrInvalid, "delegation %s does not sign documents", quote([]byte(id)))
	case !listHas(d.Scope.Hosts, next.Server):
		return refuse(ErrInvalid, "delegation %s does not cover server %s", quote([]byte(id)), quote([]byte(next.Server)))
	}
	if field := fixedFieldChanged(applied, next); field != "" {
		return refuse(ErrInvalid, "%s is not the delegation's to change", field)
	}
	return checkDelegatedAccounts(applied, next, id, d.Scope)
}

// signsDocuments is the one rule that [checkDelegatedStep] and [NamespaceKeys] share, so the delegated namespace gives
// every key that the check could accept.
func (d Delegation) signsDocuments() bool { return d.Scope.hasKind("policy") }

// checkDelegatedNoWindow refuses a delegated grants document that has confirm_by: only the owner confirms a change, so
// a delegate could otherwise arm a revert that the owner never asked for.
func checkDelegatedNoWindow(kind Kind, g *Grants) error {
	if kind == KindGrantsDelegated && g.ConfirmBy != 0 {
		return refuse(ErrInvalid, "a delegated document has no confirm_by, since only the owner confirms a change")
	}
	return nil
}

// delegateMayChange are the fields of a grants document that a delegate may change. Version and previous are here
// because the chain check holds them to their step.
var delegateMayChange = map[string]bool{"Accounts": true, "Version": true, "Previous": true}

// notCompared are the fields that [fixedFieldChanged] leaves out although a delegate may not change them. A delegated
// document never has confirm_by and the applied one may, so comparing the field would refuse every delegated step after
// an owner document with a window.
var notCompared = map[string]bool{"ConfirmBy": true}

// fixedFieldChanged walks the fields of the type, so that one added later is compared without a change here. It reads
// the 2 documents in place, since encoding them to compare bytes would allocate 2 copies of up to 4 MiB while apply
// holds both.
func fixedFieldChanged(applied, next Grants) string {
	was, now := reflect.ValueOf(applied), reflect.ValueOf(next)
	for i := range was.NumField() {
		f := was.Type().Field(i)
		if !delegateMayChange[f.Name] && !notCompared[f.Name] && !same(was.Field(i), now.Field(i)) {
			name, _, _ := strings.Cut(f.Tag.Get("bundle"), ",")
			return name
		}
	}
	return ""
}

// same reports whether a and b, 2 values of 1 type, are equal. A kind that the grants types do not use is not equal,
// so that a field of a new kind is refused until this learns it.
func same(a, b reflect.Value) bool {
	//nolint:exhaustive // the kinds the types of a document use are here, and the rest are refused
	switch a.Kind() {
	case reflect.String:
		return a.String() == b.String()
	case reflect.Bool:
		return a.Bool() == b.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return a.Int() == b.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return a.Uint() == b.Uint()
	case reflect.Struct:
		for i := range a.NumField() {
			if !same(a.Field(i), b.Field(i)) {
				return false
			}
		}
		return true
	case reflect.Slice:
		if a.Len() != b.Len() {
			return false
		}
		for i := range a.Len() {
			if !same(a.Index(i), b.Index(i)) {
				return false
			}
		}
		return true
	}
	return false
}

func checkDelegatedAccounts(applied, next Grants, id string, scope DelegationScope) error {
	for e := range next.Accounts.All() {
		old, had := applied.Accounts.Get(e.Name)
		name := quote([]byte(e.Name))
		if !listEqual(old.AdminPrincipals, e.Value.AdminPrincipals) {
			return refuse(ErrInvalid, "account %s: the admin principals changed", name)
		}
		if had && listEqual(old.RoutinePrincipals, e.Value.RoutinePrincipals) && listEqual(old.Bounded, e.Value.Bounded) &&
			sameDelegated(old.Delegated, e.Value.Delegated) {
			continue
		}
		if !listHas(scope.Accounts, e.Name) {
			return refuse(ErrInvalid, "account %s is outside delegation %s", name, quote([]byte(id)))
		}
		for _, l := range e.Value.Bounded.All() {
			if !listHas(old.Bounded, l) {
				return refuse(ErrInvalid, "account %s: a bounded line was added", name)
			}
		}
		for _, l := range old.Bounded.All() {
			if l.CA != id && !listHas(e.Value.Bounded, l) {
				return refuse(ErrInvalid, "account %s: a bounded line of %s was removed, and it is not delegation %s's", name, quote([]byte(l.CA)), quote([]byte(id)))
			}
		}
		for _, p := range e.Value.RoutinePrincipals.All() {
			if !listHas(old.RoutinePrincipals, p) {
				return refuse(ErrInvalid, "account %s: the principal %s was added to routine_principals, and a delegate adds to delegated only", name, quote([]byte(p)))
			}
		}
		if err := checkDelegatedLists(old, e.Value, e.Name, id, next.Server); err != nil {
			return err
		}
	}
	for e := range applied.Accounts.All() {
		if _, kept := next.Accounts.Get(e.Name); kept {
			continue
		}
		name := quote([]byte(e.Name))
		switch {
		case !listHas(scope.Accounts, e.Name):
			return refuse(ErrInvalid, "account %s is outside delegation %s, and was removed", name, quote([]byte(id)))
		case e.Value.AdminPrincipals.Len() > 0:
			return refuse(ErrInvalid, "account %s has admin principals, and was removed", name)
		}
		for _, l := range e.Value.Bounded.All() {
			if l.CA != id {
				return refuse(ErrInvalid, "account %s has a bounded line of %s, which is not delegation %s's, and was removed", name, quote([]byte(l.CA)), quote([]byte(id)))
			}
		}
		for by := range e.Value.Delegated.All() {
			if by.Name != id {
				return refuse(ErrInvalid, "account %s has principals of delegation %s, which are not delegation %s's, and was removed", name, quote([]byte(by.Name)), quote([]byte(id)))
			}
		}
	}
	return nil
}

// checkDelegatedLists holds the delegated principals of an account of next to what delegation id may do: leave
// those of every other delegation as they are, and in its own list remove any and add "<account>@<server>".
func checkDelegatedLists(old, now Account, account, id, server string) error {
	name := quote([]byte(account))
	for by := range now.Delegated.All() {
		was, had := old.Delegated.Get(by.Name)
		if by.Name != id {
			if !had {
				return refuse(ErrInvalid, "account %s: a list of principals of delegation %s was added, and it is not delegation %s's", name, quote([]byte(by.Name)), quote([]byte(id)))
			}
			if !listEqual(was, by.Value) {
				return refuse(ErrInvalid, "account %s: the principals of delegation %s changed, and they are not delegation %s's", name, quote([]byte(by.Name)), quote([]byte(id)))
			}
			continue
		}
		for _, p := range by.Value.All() {
			if !listHas(was, p) && p != account+"@"+server {
				return refuse(ErrInvalid, "account %s: the principal %s is not %s@%s, the only one a delegate may add", name, quote([]byte(p)), account, server)
			}
		}
	}
	for by := range old.Delegated.All() {
		if _, kept := now.Delegated.Get(by.Name); !kept && by.Name != id {
			return refuse(ErrInvalid, "account %s: the principals of delegation %s were removed, and they are not delegation %s's", name, quote([]byte(by.Name)), quote([]byte(id)))
		}
	}
	return nil
}

func sameDelegated(a, b Entries[List[string]]) bool {
	if a.Len() != b.Len() {
		return false
	}
	for i := range a.Len() {
		x, y := a.At(i), b.At(i)
		if x.Name != y.Name || !listEqual(x.Value, y.Value) {
			return false
		}
	}
	return true
}
