package bundle

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Each rule of a grants document reads the document alone, with no dependence on the host, the time or another
// document, so that [Parse] is a function of the signed bytes. The refusals quote attacker text only through [quote].

const (
	// MaxThreshold is the most signatures of a quorum, since a signed object carries at most 16 signatures. It is also
	// the most that an admin_threshold, a delegation's quorum or an anchor's threshold may be.
	MaxThreshold = 15
	// MaxAdminKeys is the most admin keys that a grants document, a policy document or an anchor holds. The tag
	// `max=16` of each document's admin_keys field is this number.
	MaxAdminKeys = 16
	// MaxRecoveryKeys is the most recovery keys that a grants document carries, and so the most admin keys of kind
	// recovery that a policy holds. The tag `max=4` of Grants.RecoveryKeys is this number.
	MaxRecoveryKeys = 4
	// MaxBreakGlass is the most break-glass keys that a grants document or an anchor holds. The tag `max=16` of
	// Grants.BreakGlass is this number.
	MaxBreakGlass = 16
	// maxSyncHours is a year, since a longer window is the same as never dropping.
	maxSyncHours = 24 * 366
)

// validateGrants holds a decoded grants document to every rule of the format. The order only decides which refusal a
// document that breaks several gets.
func validateGrants(g *Grants) error {
	for _, rule := range []func(*Grants) error{
		checkHeader, checkKeys, checkRecoveryKeys, checkHostCert, checkThreshold, checkSync, checkOperator, checkRootAccounts,
		checkAccounts, checkRoles, checkDelegations, checkDelegatedPrincipals, checkBounded, checkVendor,
	} {
		if err := rule(g); err != nil {
			return err
		}
	}
	return nil
}

func checkHeader(g *Grants) error {
	switch {
	case !names.ValidTenant(g.Tenant):
		return refuse(ErrName, "tenant %s", quote([]byte(g.Tenant)))
	case !ValidServer(g.Server):
		return refuse(ErrName, "server %s", quote([]byte(g.Server)))
	case g.Version == 0:
		return refuse(ErrInvalid, "version 0")
	case g.Expires <= 0:
		return refuse(ErrInvalid, "expires %d is not a Unix time after 1970", g.Expires)
	case g.ConfirmBy < 0:
		return refuse(ErrInvalid, "confirm_by %d is not a Unix time after 1970", g.ConfirmBy)
	case g.Previous != "" && !names.ValidPreviousHash(g.Previous):
		return refuse(ErrInvalid, "previous %s is not sha256: and 64 hex digits", quote([]byte(g.Previous)))
	}
	return nil
}

type keyAt struct {
	field, name string
	index       int
}

func (k keyAt) String() string {
	if k.name != "" {
		return fmt.Sprintf("%s[%s].keys[%d]", k.field, quote([]byte(k.name)), k.index)
	}
	return fmt.Sprintf("%s[%d]", k.field, k.index)
}

// checkKeys parses every key field and refuses a key that sits in 2 places, which would let the holder of 1 key act in
// 2 roles. A key and its FIDO twin on the same point are 1 key, since whoever holds the secret of one signs as the
// other.
func checkKeys(g *Grants) error {
	seen := map[string]keyAt{}
	add := func(at keyAt, line string) (ssh.PublicKey, error) {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("%v: %w", at, err)
		}
		id := sshsig.SecretID(k)
		if prev, dup := seen[id]; dup {
			return nil, refuse(ErrKey, "%v is the same key as %v, and a key has 1 role", at, prev)
		}
		seen[id] = at
		return k, nil
	}
	list := func(field, name string, l List[string]) error {
		for i, line := range l.All() {
			if _, err := add(keyAt{field, name, i}, line); err != nil {
				return err
			}
		}
		return nil
	}
	if err := list("admin_keys", "", g.AdminKeys); err != nil {
		return err
	}
	if err := list("read_keys", "", g.ReadKeys); err != nil {
		return err
	}
	for i := range g.Agents.Len() {
		if err := list("agents", g.Agents.At(i).Name, g.Agents.At(i).Value.Keys); err != nil {
			return err
		}
	}
	for _, one := range []struct{ field, line string }{{"routine_ca", g.RoutineCA}, {"narrowing_key", g.NarrowingKey}} {
		if one.line == "" {
			continue
		}
		if _, err := add(keyAt{field: one.field}, one.line); err != nil {
			return err
		}
	}
	for i, line := range g.SyncKeys.All() {
		k, err := add(keyAt{"sync_keys", "", i}, line)
		if err != nil {
			return err
		}
		if !names.SyncKey.Allows(k) {
			return refuse(ErrKey, "sync_keys[%d] is %s, and the coordinator's sync key is %s", i, k.Type(), names.SyncKey.Wanted())
		}
	}
	for i := range g.Delegations.Len() {
		if err := list("delegations", g.Delegations.At(i).Name, g.Delegations.At(i).Value.Keys); err != nil {
			return err
		}
	}
	return list("break_glass", "", g.BreakGlass)
}

// checkRecoveryKeys holds each recovery key to being 1 of the admin keys in the same encoding, and to appearing once.
// An admin key's FIDO twin is not that admin key here, because verifiers trust exact encodings.
func checkRecoveryKeys(g *Grants) error {
	admin := make(map[string]bool, g.AdminKeys.Len())
	for _, line := range g.AdminKeys.All() {
		k, err := names.KeyLine(line)
		if err != nil {
			return err
		}
		admin[string(k.Marshal())] = true
	}
	seen := make(map[string]bool, g.RecoveryKeys.Len())
	for i, line := range g.RecoveryKeys.All() {
		k, err := names.KeyLine(line)
		if err != nil {
			return fmt.Errorf("recovery_keys[%d]: %w", i, err)
		}
		w := string(k.Marshal())
		switch {
		case seen[w]:
			return refuse(ErrKey, "recovery_keys[%d] repeats an earlier recovery key", i)
		case !admin[w]:
			return refuse(ErrInvalid, "recovery_keys[%d] is not 1 of the admin keys", i)
		}
		seen[w] = true
	}
	return nil
}

func checkHostCert(g *Grants) error {
	if g.HostCertKeep && g.HostCert != "" {
		return refuse(ErrInvalid, "host_cert_keep and host_cert both set")
	}
	if g.HostCert == "" {
		return nil
	}
	_, err := HostCert(g.HostCert)
	return err
}

func checkThreshold(g *Grants) error {
	if t, n := g.AdminThreshold, uint64(g.AdminKeys.Len()); t < 1 || t > n || t > MaxThreshold { //nolint:gosec // Len is not negative
		return refuse(ErrInvalid, "admin_threshold %d with %d admin keys (want 1 to the number of keys, and at most %d)", t, n, MaxThreshold)
	}
	return nil
}

func checkSync(g *Grants) error {
	switch h := g.RoutineSyncHours; {
	case h > maxSyncHours:
		return refuse(ErrInvalid, "routine_sync_hours %d is over a year", h)
	case h > 0 && g.SyncKeys.Len() == 0:
		return refuse(ErrInvalid, "routine_sync_hours needs sync keys: without one no host can verify a sync, so routine access would always drop")
	}
	return nil
}

func checkOperator(g *Grants) error {
	if g.RoutineCAOperator != "" && g.RoutineCAOperator != names.OperatorCustomer {
		return refuse(ErrInvalid, "routine_ca_operator %s (absent means the vendor, and the only value written is %q)", quote([]byte(g.RoutineCAOperator)), names.OperatorCustomer)
	}
	return nil
}

func accountName(slot, s string) error {
	if !names.ValidAccount(s) {
		return refuse(ErrName, "%s %s", slot, quote([]byte(s)))
	}
	return reserved(slot, s)
}

func reserved(slot, s string) error {
	if names.Reserved(s) {
		return refuse(ErrName, "%s %s is reserved", slot, quote([]byte(s)))
	}
	return nil
}

func notTilismRoot(slot, s string) error {
	if names.RootAccountOnly(s) {
		return refuse(ErrName, "%s %s is Tilism Access's root account, which a document names only as the root account", slot, quote([]byte(s)))
	}
	return nil
}

func principal(slot, s string) error {
	if !names.ValidPrincipal(s) {
		return refuse(ErrName, "%s %s is not account@host, or its account is reserved", slot, quote([]byte(s)))
	}
	return nil
}

// notRoot refuses the names that reach root by themselves: root, the root account and the break-glass account. The
// probe's account is reserved.
func notRoot(g *Grants, slot, s string) error {
	if s == "root" || s == g.RootAccount || s == g.BreakGlassAccount {
		return refuse(ErrInvalid, "%s %s is the root account or the break-glass account", slot, quote([]byte(s)))
	}
	return nil
}

// checkRootAccounts keeps the root and break-glass accounts reachable only by an admin or delegate certificate: a
// routine principal, a routine bounded line or a role on them would give root to the routine CA by the back door. The
// break-glass account never takes [names.RootAccountOnly]'s name.
func checkRootAccounts(g *Grants) error {
	ra, bg := g.RootAccount, g.BreakGlassAccount
	switch {
	case bg != "" && ra == "":
		return refuse(ErrInvalid, "break_glass_account without root_account")
	case ra != "" && bg == "" && g.BreakGlass.Len() > 0:
		return refuse(ErrInvalid, "emergency keys on a host with a root account need break_glass_account: root cannot log in there, so a key on it reaches nothing")
	case ra != "" && ra == bg:
		return refuse(ErrInvalid, "break_glass_account is the root account")
	}
	for _, a := range []struct{ slot, name string }{{"root_account", ra}, {"break_glass_account", bg}} {
		if a.name == "" {
			continue
		}
		if err := accountName(a.slot, a.name); err != nil {
			return err
		}
		if a.name == "root" {
			return refuse(ErrInvalid, "%s is root, and the root account is another account", a.slot)
		}
		if acc, ok := g.Accounts.Get(a.name); ok {
			if acc.RoutinePrincipals.Len() > 0 {
				return refuse(ErrInvalid, "account %s has routine principals, and the %s takes certificates from an admin or delegate key only", quote([]byte(a.name)), a.slot)
			}
			if hasRoutineLine(acc) {
				return refuse(ErrInvalid, "account %s has a bounded line of the routine CA, and the %s takes certificates from an admin or delegate key only", quote([]byte(a.name)), a.slot)
			}
		}
	}
	return notTilismRoot("break_glass_account", bg)
}

func checkAccounts(g *Grants) error {
	for i := range g.Agents.Len() {
		name := g.Agents.At(i).Name
		if err := accountName("agent name", name); err != nil {
			return err
		}
		if err := notTilismRoot("agent name", name); err != nil {
			return err
		}
	}
	for i := range g.Accounts.Len() {
		e := g.Accounts.At(i)
		if err := accountName("account name", e.Name); err != nil {
			return err
		}
		for _, p := range e.Value.AdminPrincipals.All() {
			if err := principal("admin principal", p); err != nil {
				return err
			}
		}
		for _, p := range e.Value.RoutinePrincipals.All() {
			if err := principal("routine principal", p); err != nil {
				return err
			}
			// A routine principal with no routine CA renders nothing, so it is refused as a routine bounded line is.
			if g.RoutineCA == "" {
				return refuse(ErrInvalid, "account %s: a routine principal, and the document has no routine CA", quote([]byte(e.Name)))
			}
		}
	}
	return nil
}

// checkDelegatedPrincipals requires each principal that a delegate added to come from a policy delegation that names its
// account and the document's server, so an owner who narrows a delegation has to drop what it granted.
func checkDelegatedPrincipals(g *Grants) error {
	for i := range g.Accounts.Len() {
		e := g.Accounts.At(i)
		name := quote([]byte(e.Name))
		for by := range e.Value.Delegated.All() {
			d, held := g.Delegations.Get(by.Name)
			switch {
			case !held:
				return refuse(ErrInvalid, "account %s: principals under %s, which is no delegation of the document", name, quote([]byte(by.Name)))
			case !d.Scope.hasKind("policy"):
				return refuse(ErrInvalid, "account %s: principals under delegation %s, which does not sign documents", name, quote([]byte(by.Name)))
			case !listHas(d.Scope.Accounts, e.Name):
				return refuse(ErrInvalid, "account %s: principals under delegation %s, whose scope does not name the account", name, quote([]byte(by.Name)))
			case !listHas(d.Scope.Hosts, g.Server):
				return refuse(ErrInvalid, "account %s: principals under delegation %s, whose scope does not name the server %s", name, quote([]byte(by.Name)), quote([]byte(g.Server)))
			}
			for _, p := range by.Value.All() {
				if err := principal("delegated principal", p); err != nil {
					return err
				}
				if g.RoutineCA == "" {
					return refuse(ErrInvalid, "account %s: a delegated principal, and the document has no routine CA", name)
				}
			}
		}
	}
	return nil
}

// ValidCommand holds a sudo command to an absolute clean path with literal arguments in printable ASCII, single spaces,
// and no character that sudoers or a shell reads as syntax or a wildcard. A trailing "/" would be a sudoers directory
// spec that allows every command under it.
func ValidCommand(c string) bool {
	program, _, _ := strings.Cut(c, " ")
	if program == "" || program[0] != '/' || path.Clean(program) != program || strings.HasSuffix(program, "/") {
		return false
	}
	if !names.Printable(c) || strings.ContainsAny(c, ",:=\\*?[]!(){}#$\"'`;&|<>") {
		return false
	}
	return !strings.HasSuffix(c, " ") && !strings.Contains(c, "  ")
}

func checkRoles(g *Grants) error {
	for i := range g.Roles.Len() {
		e := g.Roles.At(i)
		r := e.Value
		if err := accountName("role name", e.Name); err != nil {
			return err
		}
		if err := accountName("role account", r.Account); err != nil {
			return err
		}
		if err := notRoot(g, "role account", r.Account); err != nil {
			return err
		}
		if err := notTilismRoot("role account", r.Account); err != nil {
			return err
		}
		for _, grp := range r.Groups.All() {
			if err := accountName("role group", grp); err != nil {
				return err
			}
		}
		for _, c := range r.Sudo.All() {
			if !ValidCommand(c) {
				return refuse(ErrName, "sudo command %s", quote([]byte(c)))
			}
		}
		for j := range r.SudoAs.Len() {
			u := r.SudoAs.At(j)
			if err := accountName("run-as user", u.Name); err != nil {
				return err
			}
			if err := notRoot(g, "run-as user", u.Name); err != nil {
				return err
			}
			if err := notTilismRoot("run-as user", u.Name); err != nil {
				return err
			}
			for _, c := range u.Value.All() {
				if !ValidCommand(c) {
					return refuse(ErrName, "sudo command %s as %s", quote([]byte(c)), quote([]byte(u.Name)))
				}
			}
		}
	}
	return nil
}

func checkDelegations(g *Grants) error {
	reaching := rootReaching(g)
	for i := range g.Delegations.Len() {
		e := g.Delegations.At(i)
		d := e.Value
		if !names.ValidDelegation(e.Name) {
			return refuse(ErrName, "delegation ID %s", quote([]byte(e.Name)))
		}
		if err := reserved("delegation ID", e.Name); err != nil {
			return err
		}
		if q, n := d.Quorum, uint64(d.Keys.Len()); q < 1 || q > n || q > MaxThreshold { //nolint:gosec // Len is not negative
			return refuse(ErrInvalid, "delegation %s: quorum %d with %d keys (want 1 to the number of keys, and at most %d)", quote([]byte(e.Name)), q, n, MaxThreshold)
		}
		if d.Expires <= 0 {
			return refuse(ErrInvalid, "delegation %s: expires %d is not a Unix time after 1970", quote([]byte(e.Name)), d.Expires)
		}
		if err := checkScope(reaching, e.Name, d.Scope); err != nil {
			return err
		}
	}
	return nil
}

func (s DelegationScope) hasKind(kind string) bool {
	for _, k := range s.Kinds.All() {
		if k == kind {
			return true
		}
	}
	return false
}

// checkScope keeps every account of a policy-kind scope out of the accounts that reach root and the name that
// [names.RootAccountOnly] keeps for a root account, since a policy delegate adds routine principals with a quorum of its
// own and no admin threshold. A cert-kind scope may name them, because only the owner writes bounded lines.
func checkScope(reaching map[string]string, id string, s DelegationScope) error {
	if s.Hosts.Len() == 0 || s.Kinds.Len() == 0 {
		return refuse(ErrInvalid, "delegation %s: hosts and kinds are required", quote([]byte(id)))
	}
	for _, k := range s.Kinds.All() {
		if k != "cert" && k != "policy" {
			return refuse(ErrInvalid, "delegation %s: unknown kind %s", quote([]byte(id)), quote([]byte(k)))
		}
	}
	for _, h := range s.Hosts.All() {
		if !names.ValidHost(h) {
			return refuse(ErrName, "delegation %s: host %s", quote([]byte(id)), quote([]byte(h)))
		}
	}
	for _, a := range s.Accounts.All() {
		if err := accountName("delegation account", a); err != nil {
			return err
		}
		if !s.hasKind("policy") {
			continue
		}
		if err := notTilismRoot("delegation account", a); err != nil {
			return err
		}
		if why, ok := reaching[a]; ok {
			return refuse(ErrInvalid, "delegation %s signs documents, and its account %s reaches root, because %s", quote([]byte(id)), quote([]byte(a)), why)
		}
	}
	return nil
}

// checkBounded holds every bounded line to its grammar and to a CA that the document has, and a delegation's line on an
// account that reaches root to a command.
func checkBounded(g *Grants) error {
	var reaching map[string]string
	for i := range g.Accounts.Len() {
		e := g.Accounts.At(i)
		for _, l := range e.Value.Bounded.All() {
			if err := principal("bounded line principal", l.Principal); err != nil {
				return err
			}
			if !names.ValidLineCommand(l.Command) {
				return refuse(ErrName, "account %s: bounded line command %s", quote([]byte(e.Name)), quote([]byte(l.Command)))
			}
			if l.From != "" && !names.ValidLineFrom(l.From) {
				return refuse(ErrName, "account %s: bounded line from %s", quote([]byte(e.Name)), quote([]byte(l.From)))
			}
			if l.CA == "routine" {
				if g.RoutineCA == "" {
					return refuse(ErrInvalid, "account %s: a bounded line of the routine CA, and the document has none", quote([]byte(e.Name)))
				}
				// A routine line on root is an envelope's, and 1 stolen routine CA key must not open a root shell with it.
				if e.Name == names.RootAccount && l.Command == "" {
					return refuse(ErrInvalid, "account %s: a bounded line of the routine CA has no command", quote([]byte(e.Name)))
				}
				continue
			}
			d, _ := g.Delegations.Get(l.CA)
			if l.Command == "" {
				if reaching == nil {
					reaching = rootReaching(g)
				}
				// Delegated root approval is bounded root: 1 stolen delegate key must not open a root shell.
				if why, ok := reaching[e.Name]; ok {
					return refuse(ErrInvalid, "account %s: a bounded line of delegation %s has no command, and the account reaches root, because %s", quote([]byte(e.Name)), quote([]byte(l.CA)), why)
				}
			}
			switch {
			case !d.Scope.hasKind("cert"):
				return refuse(ErrInvalid, "account %s: a bounded line names %s, which is no delegation that signs certificates", quote([]byte(e.Name)), quote([]byte(l.CA)))
			case !listHas(d.Scope.Accounts, e.Name):
				return refuse(ErrInvalid, "account %s: a bounded line names %s, whose scope does not name the account", quote([]byte(e.Name)), quote([]byte(l.CA)))
			case !listHas(d.Scope.Hosts, g.Server):
				return refuse(ErrInvalid, "account %s: a bounded line names %s, whose scope does not name the server %s", quote([]byte(e.Name)), quote([]byte(l.CA)), quote([]byte(g.Server)))
			}
		}
	}
	return nil
}

// RootReaching returns the accounts of g that reach root, each with the reason, by the walk that [Parse] holds a document
// to. extra are the host-dependent seeds that Parse never reads, which apply takes from rootgroups.Seeds.
func (g Grants) RootReaching(extra ...names.Seed) map[string]string {
	return rootReaching(&g, extra...)
}

// VendorOperated reports whether the routine CA is held by the vendor, which is what an absent routine_ca_operator means.
func (g Grants) VendorOperated() bool { return g.RoutineCAOperator != names.OperatorCustomer }

// rootReaching returns the accounts that reach root, each with the reason: root, toor, the root account, the break-glass
// account, the extra seeds, and what [names.RootReaching] finds from the roles.
func rootReaching(g *Grants, extra ...names.Seed) map[string]string {
	seeds := slices.Clone(extra)
	if g.RootAccount != "" {
		seeds = append(seeds, names.Seed{Account: g.RootAccount, Reason: "it is the root account"})
	}
	if g.BreakGlassAccount != "" {
		seeds = append(seeds, names.Seed{Account: g.BreakGlassAccount, Reason: "it is the break-glass account"})
	}
	roles := make([]names.Role, 0, g.Roles.Len())
	for e := range g.Roles.All() {
		r := names.Role{Name: e.Name, Account: e.Value.Account, Sudo: e.Value.Sudo.Len() > 0}
		for u := range e.Value.SudoAs.All() {
			if u.Value.Len() > 0 {
				r.RunsAs = append(r.RunsAs, u.Name)
			}
		}
		roles = append(roles, r)
	}
	return names.RootReaching(seeds, roles)
}

// checkVendor keeps a vendor-run routine CA out of root and everything that reaches it, since a routine principal or a
// routine bounded line there would give root to whoever holds the CA key. A routine bounded line on any other account
// is allowed.
func checkVendor(g *Grants) error {
	if !g.VendorOperated() {
		return nil
	}
	var reaching map[string]string
	for i := range g.Accounts.Len() {
		e := g.Accounts.At(i)
		if e.Value.RoutinePrincipals.Len() == 0 && !hasRoutineLine(e.Value) {
			continue
		}
		if reaching == nil {
			reaching = rootReaching(g)
		}
		if why, ok := reaching[e.Name]; ok {
			return refuse(ErrInvalid, "account %s: the routine CA is run by the vendor, and %s, so it cannot be trusted there", quote([]byte(e.Name)), why)
		}
	}
	return nil
}

func hasRoutineLine(a Account) bool {
	for _, l := range a.Bounded.All() {
		if l.CA == "routine" {
			return true
		}
	}
	return false
}
