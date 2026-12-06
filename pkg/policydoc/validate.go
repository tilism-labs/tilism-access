package policydoc

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Each rule of a policy document reads the document alone, which is what lets [Parse] be a function of the signed bytes.
// Attacker text is quoted only through [quote].

const (
	MinTTL = 60
	MaxTTL = 24 * 3600
	// UnprovenCertEnd is how far past its writer's clock a revocation entry for a login certificate ends when the writer
	// can't prove the certificate's expiry. No login certificate outlives it, because it is MaxTTL and 1 hour more for a
	// start that a CA set ahead of the writer's clock.
	UnprovenCertEnd = 90_000
	MaxEnvelopeTTL  = 3600
	// MaxVendorRoutineTTL is the longest certificate that a routine grant may allow when the vendor holds the key of the
	// routine CA, so a certificate stolen from a CA that the vendor holds lives at most an hour.
	MaxVendorRoutineTTL = 3600
	DefaultTTL          = 3600
	// MaxExpires is the latest value of a policy's or a delegation's expires, 9999-12-31T23:59:59Z, the last second that
	// an RFC 3339 spelling with 4 digits for the year can write, so every expires can be written in policy.yaml.
	MaxExpires = 253_402_300_799

	// maxSyncHours is a year, since a longer window is the same as never dropping.
	maxSyncHours = 24 * 366
	MaxCommand   = 200
	// OwnerWho is the identity that a grant names for the owner's own logins, which no agent may take.
	OwnerWho = "owner"
	// OwnerLoginKeyID is the key ID of the owner's login certificate. No agent may take it, or a helper would show that
	// agent's certificate as the owner's login.
	OwnerLoginKeyID = "owner-login"
)

// ValidAgentName reports whether name may name an agent: an account name other than [OwnerWho], [OwnerLoginKeyID] and a
// name that [names.RootAccountOnly] keeps for a root account. It is the 1 owner of that grammar, so a name that no
// policy can hold is refused where it is read.
func ValidAgentName(name string) bool {
	return names.ValidAccount(name) && name != OwnerWho && name != OwnerLoginKeyID && !names.RootAccountOnly(name)
}

// ValidOn reports whether on is spelled as the on of a grant or a scope: "*", the key of a host, or "tag:" and a tag.
// It judges the spelling alone, not whether a document has the host or the tag.
func ValidOn(on string) bool {
	return on == "*" || names.ValidLowerHost(strings.TrimPrefix(on, "tag:"))
}

// ValidRoutineTTL reports whether ttl is allowed as the ttl_s of a routine grant, [MinTTL] to [MaxTTL] seconds. A grant
// that leaves its ttl_s out takes the default, which this does not judge.
func ValidRoutineTTL(ttl uint64) bool {
	return ttl >= MinTTL && ttl <= MaxTTL
}

func validate(d *Doc) error {
	c := &checker{d: d}
	for _, rule := range []func() error{
		c.header, c.keys, c.threshold, c.adminKeys, c.sync, c.operator, c.caHost, c.roots, c.hosts, c.roles, c.agents, c.grants, c.delegations,
		c.services, c.vendor,
	} {
		if err := rule(); err != nil {
			return err
		}
	}
	return nil
}

type checker struct {
	d    *Doc
	tags map[string]bool
	// rootNames are the accounts that are root by name: root, toor (uid 0 on the BSDs), and the root account and the owner's
	// account of every host that has a root account.
	rootNames map[string]bool
}

// roots must run before any rule reads rootNames, since a host's role is checked against the root accounts of hosts that
// come after it.
func (c *checker) roots() error {
	c.rootNames = map[string]bool{names.RootAccount: true, names.BSDRootAccount: true}
	for h := range c.d.Hosts.All() {
		if h.Value.RootAccount != "" {
			c.rootNames[h.Value.RootAccount] = true
		}
		if owner := h.Value.OwnerAccount(); owner != "" {
			c.rootNames[owner] = true
		}
	}
	return nil
}

func tenantAndVersion(tenant string, version uint64) error {
	switch {
	case !names.ValidTenant(tenant):
		return refuseAt("tenant", ErrName, "%s is not a tenant ID", quote(tenant))
	case version == 0:
		return refuseAt("version", ErrInvalid, "0, and the first version is 1")
	}
	return nil
}

func validExpires(t int64) bool {
	return t > 0 && t <= MaxExpires
}

func (c *checker) header() error {
	d := c.d
	if err := tenantAndVersion(d.Tenant, d.Version); err != nil {
		return err
	}
	switch {
	case !validExpires(d.Expires):
		return refuseAt("expires", ErrInvalid, "%d is not a Unix time after 1970 and at most %d", d.Expires, MaxExpires)
	case d.Version == 1 && d.Previous != "":
		return refuseAt("previous", ErrInvalid, "version 1 follows no document, and has a previous")
	case d.Version > 1 && !names.ValidPreviousHash(d.Previous):
		return refuseAt("previous", ErrInvalid, "%s is not sha256: and 64 hex digits, which every document after version 1 needs", quote(d.Previous))
	}
	return nil
}

var readKeyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}

// fidoTypes are the FIDO types of a key line, which sshd never holds as a host key. A revoked host key may be of any other
// type that [names.KeyLine] accepts, so a type that key lines gain is a revoked host key's too.
var fidoTypes = []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256}

// keys refuses a key that sits in 2 places, since 1 key in 2 roles would let its holder act in both, and a key and its
// FIDO twin on the same point are 1 key ([sshsig.SecretID]). A read key is never a FIDO key, because it signs with no
// touch, and a revoked host key is never also a key that signs.
func (c *checker) keys() error {
	d := c.d
	seen := map[string]string{}
	points := map[string]string{}
	add := func(at, line string) (ssh.PublicKey, error) {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, canon.At(at, err)
		}
		id := sshsig.SecretID(k)
		if prev, dup := seen[id]; dup {
			return nil, refuseAt(at, ErrKey, "is the same key as %s, and a key has 1 role", prev)
		}
		seen[id] = at
		if point, ok := p256Point(k); ok {
			points[point] = at
		}
		return k, nil
	}
	ofType := func(role string, types ...string) func(at, line string) (ssh.PublicKey, error) {
		return func(at, line string) (ssh.PublicKey, error) {
			k, err := add(at, line)
			if err == nil && !slices.Contains(types, k.Type()) {
				return nil, refuseAt(at, ErrKey, "is %s, and %s", k.Type(), role)
			}
			return k, err
		}
	}
	readKey := ofType("a read key is ed25519 or ecdsa-sha2-nistp256", readKeyTypes...)
	syncKey := ofType("a sync key is ed25519", ssh.KeyAlgoED25519)
	hostKey := func(at, line string) (ssh.PublicKey, error) {
		k, err := add(at, line)
		if err == nil && slices.Contains(fidoTypes, k.Type()) {
			return nil, refuseAt(at, ErrKey, "is %s, and a revoked host key is not a FIDO key", k.Type())
		}
		return k, err
	}
	for i, k := range d.AdminKeys.All() {
		if _, err := add(canon.PathField(canon.PathIndex("admin_keys", i), "key"), k.Key); err != nil {
			return err
		}
	}
	if err := readKeys(d.ReadKeys, readKey); err != nil {
		return err
	}
	for _, one := range []struct{ path, line string }{{"routine_ca", d.RoutineCA}, {"ca_host.relay_key", d.CAHost.RelayKey}, {"narrowing_key", d.NarrowingKey}} {
		if one.line == "" {
			continue
		}
		if _, err := add(one.path, one.line); err != nil {
			return err
		}
	}
	for i, line := range d.SyncKeys.All() {
		if _, err := syncKey(canon.PathIndex("sync_keys", i), line); err != nil {
			return err
		}
	}
	for i, line := range d.BreakGlass.All() {
		if _, err := add(canon.PathIndex("break_glass", i), line); err != nil {
			return err
		}
	}
	for i, line := range d.RevokedHostKeys.All() {
		if _, err := hostKey(canon.PathIndex("revoked_host_keys", i), line); err != nil {
			return err
		}
	}
	for a := range d.Agents.All() {
		if _, err := add(canon.PathField(canon.PathKey("agents", a.Name), "key"), a.Value.Key); err != nil {
			return err
		}
	}
	for del := range d.Delegations.All() {
		keys := canon.PathField(canon.PathKey("delegations", del.Name), "keys")
		for i, line := range del.Value.Keys.All() {
			if _, err := add(canon.PathIndex(keys, i), line); err != nil {
				return err
			}
		}
	}
	return sealsOpenNoKey(d.ReadKeys, points)
}

var adminKinds = []string{"se", "sk", KindSoftware, KindRecovery, "device"}

// AdminKinds is the kinds an admin key may declare, so that a reader of a device's own state holds a kind to the list that a
// policy is held to. It is a copy that the caller may change.
func AdminKinds() []string { return slices.Clone(adminKinds) }

func (c *checker) threshold() error {
	d := c.d
	if t, n := d.AdminThreshold, uint64(d.AdminKeys.Len()); t < 1 || t > n || t > bundle.MaxThreshold { //nolint:gosec // Len is not negative
		return refuseAt("admin_threshold", ErrInvalid, "%d with %d admin keys (want 1 to the number of keys, and at most %d)", t, n, bundle.MaxThreshold)
	}
	return nil
}

// adminKeys is run by [KeyList] with keys alone, so that a list and the policy it is signed beside have 1 set of rules
// for the keys they both carry.
func (c *checker) adminKeys() error {
	d := c.d
	labels := map[string]bool{}
	for i, k := range d.AdminKeys.All() {
		at := canon.PathIndex("admin_keys", i)
		switch {
		case !names.ValidAccount(k.Label):
			return refuseAt(canon.PathField(at, "label"), ErrName, "%s", quote(k.Label))
		case labels[k.Label]:
			return refuseAt(canon.PathField(at, "label"), ErrInvalid, "%s is another admin key's", quote(k.Label))
		case !slices.Contains(adminKinds, k.Kind):
			return refuseAt(canon.PathField(at, "kind"), ErrInvalid, "%s (want one of %s)", quote(k.Kind), strings.Join(adminKinds, ", "))
		}
		labels[k.Label] = true
	}
	devices := map[string]bool{}
	for i, k := range d.ReadKeys.All() {
		at := canon.PathField(canon.PathIndex("read_keys", i), "device")
		switch {
		case !labels[k.Device]:
			return refuseAt(at, ErrInvalid, "%s is the label of no admin key", quote(k.Device))
		case devices[k.Device]:
			return refuseAt(at, ErrInvalid, "%s has another read key", quote(k.Device))
		}
		devices[k.Device] = true
	}
	return recoveryCap(d.AdminKeys)
}

// recoveryCap refuses more admin keys of kind recovery than a grants document can carry ([bundle.MaxRecoveryKeys]).
// [checker.adminKeys] runs it after every label, kind and device check, so that a key that breaks one of those keeps
// its own refusal.
func recoveryCap(keys List[AdminKey]) error {
	recovery := 0
	for i, k := range keys.All() {
		if k.Kind != KindRecovery {
			continue
		}
		if recovery++; recovery > bundle.MaxRecoveryKeys {
			return refuseAt(canon.PathField(canon.PathIndex("admin_keys", i), "kind"), ErrInvalid, "is recovery key %d, and a policy has at most %d", recovery, bundle.MaxRecoveryKeys)
		}
	}
	return nil
}

func (c *checker) sync() error {
	d := c.d
	switch h := d.RoutineSyncHours; {
	case h > maxSyncHours:
		return refuseAt("routine_sync_hours", ErrInvalid, "%d is over a year", h)
	case h > 0 && d.SyncKeys.Len() == 0:
		return refuseAt("routine_sync_hours", ErrInvalid, "needs sync keys: without one no host can verify a sync, so routine access would always drop")
	}
	return nil
}

func (c *checker) operator() error {
	if op := c.d.RoutineCAOperator; op != "" && op != names.OperatorCustomer {
		return refuseAt("routine_ca_operator", ErrInvalid, "%s (absent means the vendor, and the only value written is %q)", quote(op), names.OperatorCustomer)
	}
	return nil
}

// VendorOperated reports whether the routine CA is held by the vendor, which is what an absent routine_ca_operator means. It
// is the 1 owner of that reading.
func (d Doc) VendorOperated() bool { return d.RoutineCAOperator != names.OperatorCustomer }

func (c *checker) caHost() error {
	h := c.d.CAHost
	switch {
	case h == CAHost{}:
		return nil
	case h.Name == "" || h.RelayKey == "":
		return refuseAt("ca_host", ErrInvalid, "needs a name and a relay_key")
	case !names.ValidHost(h.Name):
		return refuseAt("ca_host.name", ErrName, "%s", quote(h.Name))
	case c.d.RoutineCA == "":
		return refuseAt("ca_host", ErrInvalid, "names the machine that runs the routine CA, and the document has none")
	}
	return nil
}

// SplitTarget is the user and the host that target names as `user@host`, and whether it is a target at all. It is the 1
// owner of the target grammar, so every reader, ssh included, splits a target here and nowhere else.
func SplitTarget(target string) (user, host string, ok bool) {
	user, host, _ = strings.Cut(target, "@")
	if !names.ValidAccount(user) || !names.ValidLowerHost(host) && !ValidAddr(host) {
		return "", "", false
	}
	return user, host, true
}

func ValidTarget(s string) bool {
	_, _, ok := SplitTarget(s)
	return ok
}

// ValidReach reports whether s may reach a policy host: the host's target ([ValidTarget]) or, for a host with no target, the
// server's own name held to [names.ValidLowerHost], so it has no at sign, is never an address and is never read as an option.
func ValidReach(s string) bool {
	return ValidTarget(s) || names.ValidLowerHost(s)
}

// TargetUser is the user that a target names, which is what comes before its at sign. Text that is not a target names no
// user.
func TargetUser(target string) (user string, ok bool) {
	user, _, ok = SplitTarget(target)
	return user, ok
}

func refuseTarget(path, target string) error {
	return refuseAt(path, ErrName, "%s is not user@host with a host name or an address", quote(target))
}

// RootLogsIn reports whether root can log in on the host directly: a host with no root_account lets root log in, and one
// with a root_account does not.
func (h Host) RootLogsIn() bool {
	return h.RootAccount == ""
}

// OwnerAccount is the owner's own account on a host that has a root account, where recovery logs in and so carries the
// emergency keys, and empty on any other host. No role may give it away.
func (h Host) OwnerAccount() string {
	if h.RootLogsIn() {
		return ""
	}
	user, _ := TargetUser(h.Target)
	return user
}

// breakGlass holds a host with a root account to what the grants document asks of its break-glass account, the target's
// user: not reserved (toor is), root, the host's own root account or [names.RootAccountOnly]'s name. Without that the
// grants document never renders and the host loses its emergency keys. A target outside its grammar is refused as the
// hosts check refuses it ([refuseTarget]).
func breakGlass(at string, h Host, keys bool) error {
	if h.RootLogsIn() {
		return nil
	}
	if h.Target == "" {
		if keys {
			return refuseAt(at, ErrInvalid, "has a root account and no target, and the compile takes the break-glass account from the target")
		}
		return nil
	}
	user, ok := TargetUser(h.Target)
	target := canon.PathField(at, "target")
	switch {
	case !ok:
		return refuseTarget(target, h.Target)
	case names.Reserved(user):
		return refuseAt(target, ErrName, "the user %s is reserved, and it is the break-glass account", quote(user))
	case user == names.RootAccount || user == h.RootAccount:
		return refuseAt(target, ErrInvalid, "the user %s is root or its root account, and it is the break-glass account", quote(user))
	case names.RootAccountOnly(user):
		return refuseAt(target, ErrName, "the user %s is Tilism Access's root account, which only a host's root account may be, and it is the break-glass account", quote(user))
	}
	return nil
}

// ValidAddr reports whether s is an IP address in its one spelling, with no zone. It is the 1 owner of that question, so a
// reader of a target does not parse an address of its own.
func ValidAddr(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == s
}

// validFrom is the grammar of the addresses an agent's certificates are limited to: 1 to 200 bytes of comma-separated
// addresses and prefixes, each in its one spelling, so a prefix has its host bits clear and a single host is a bare
// address.
func validFrom(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for item := range strings.SplitSeq(s, ",") {
		if p, err := netip.ParsePrefix(item); err == nil {
			if p != p.Masked() || p.String() != item || p.Bits() == p.Addr().BitLen() || p.Addr().Is4In6() {
				return false
			}
			continue
		}
		if !ValidAddr(item) {
			return false
		}
	}
	return true
}

// hosts refuses 2 hosts that answer to 1 name or address: the owner signs each host's certificate with the principals
// the document gives it, so a host that listed another's name would be accepted as that host.
func (c *checker) hosts() error {
	c.tags = map[string]bool{}
	owner := map[string]string{}
	claim := func(path, host, name string) error {
		if name == names.HostedCAHost {
			return refuseAt(path, ErrName, "%s is the reserved CA host name of the hosted CA, which no host takes", quote(name))
		}
		if o, taken := owner[name]; taken && o != host {
			return refuseAt(path, ErrName, "%s is also a name or address of host %s", quote(name), quote(o))
		}
		owner[name] = host
		return nil
	}
	for e := range c.d.Hosts.All() {
		h, host := e.Value, e.Name
		at := canon.PathKey("hosts", host)
		if !names.ValidLowerHost(host) {
			return refuseAt(at, ErrName, "not a host name in lower case")
		}
		if err := claim(at, host, host); err != nil {
			return err
		}
		for i, n := range h.Names.All() {
			path := canon.PathIndex(canon.PathField(at, "names"), i)
			if !names.ValidLowerHost(n) {
				return refuseAt(path, ErrName, "%s", quote(n))
			}
			if err := claim(path, host, n); err != nil {
				return err
			}
		}
		for i, a := range h.Addrs.All() {
			path := canon.PathIndex(canon.PathField(at, "addrs"), i)
			if !ValidAddr(a) {
				return refuseAt(path, ErrName, "%s", quote(a))
			}
			if err := claim(path, host, a); err != nil {
				return err
			}
		}
		for i, t := range h.Tags.All() {
			if !names.ValidLowerHost(t) {
				return refuseAt(canon.PathIndex(canon.PathField(at, "tags"), i), ErrName, "%s", quote(t))
			}
			c.tags[t] = true
		}
		switch {
		case h.Port > 65535:
			return refuseAt(canon.PathField(at, "port"), ErrInvalid, "%d", h.Port)
		case h.Target != "" && !ValidTarget(h.Target):
			return refuseTarget(canon.PathField(at, "target"), h.Target)
		case h.RootAccount != "" && !names.ValidAccount(h.RootAccount):
			return refuseAt(canon.PathField(at, "root_account"), ErrName, "%s", quote(h.RootAccount))
		}
		if err := breakGlass(at, h, c.d.BreakGlass.Len() > 0); err != nil {
			return err
		}
		if err := c.hostRoles(host, h.Roles); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) hostRoles(host string, roles Entries[Role]) error {
	for e := range roles.All() {
		if err := c.roleBody(host, e.Name, e.Value); err != nil {
			return err
		}
		if g, ok := c.d.Roles.Get(e.Name); !ok || g.Account != e.Value.Account {
			return refuseAt(rolePath(host, e.Name), ErrInvalid, "replaces no global role of the account %s", quote(e.Value.Account))
		}
	}
	return nil
}

func rolePath(host, name string) string {
	if host == "" {
		return canon.PathKey("roles", name)
	}
	return canon.PathKey(canon.PathField(canon.PathKey("hosts", host), "roles"), name)
}

func (c *checker) roleBody(host, name string, r Role) error {
	at := rolePath(host, name)
	if !names.ValidAccount(name) {
		return refuseAt(at, ErrName, "the name is not an account name")
	}
	if !c.roleAccount(r.Account) {
		return refuseAt(canon.PathField(at, "account"), ErrName, "%s", quote(r.Account))
	}
	for i, g := range r.Groups.All() {
		if !names.ValidAccount(g) {
			return refuseAt(canon.PathIndex(canon.PathField(at, "groups"), i), ErrName, "%s", quote(g))
		}
	}
	for u := range r.SudoAs.All() {
		if !c.roleAccount(u.Name) {
			return refuseAt(canon.PathKey(canon.PathField(at, "sudo_as"), u.Name), ErrName, "a run-as user is an account name that is not root")
		}
	}
	return nil
}

// roleAccount reports whether s may be a role's account or run-as user: no root name of the document and none that
// [names.RootAccountOnly] keeps for a root account, since a routine certificate for 1 of them would be root.
func (c *checker) roleAccount(s string) bool {
	return names.ValidAccount(s) && !c.rootNames[s] && !names.RootAccountOnly(s)
}

func (c *checker) roles() error {
	for e := range c.d.Roles.All() {
		if err := c.roleBody("", e.Name, e.Value); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) agents() error {
	for a := range c.d.Agents.All() {
		at := canon.PathKey("agents", a.Name)
		if !ValidAgentName(a.Name) {
			return refuseAt(at, ErrName, "an agent name is an account name that is not %q, %q or %q", OwnerWho, OwnerLoginKeyID, names.TilismRootAccount)
		}
		if a.Value.From != "" && !validFrom(a.Value.From) {
			return refuseAt(canon.PathField(at, "from"), ErrName, "%s", quote(a.Value.From))
		}
	}
	return nil
}

// target holds the place at path to "*", a host of the document or "tag:" and a tag that a host has, so that a typo is
// refused and not an access that silently covers nothing.
func (c *checker) target(path, on string) error {
	if on == "*" {
		return nil
	}
	if tag, ok := strings.CutPrefix(on, "tag:"); ok {
		if !c.tags[tag] {
			return refuseAt(path, ErrInvalid, "%s is a tag that no host has", quote(on))
		}
		return nil
	}
	if _, ok := c.d.Hosts.Get(on); !ok {
		return refuseAt(path, ErrInvalid, "%s is no host of the document", quote(on))
	}
	return nil
}

// ValidCommand holds a command to printable ASCII of 1 to 200 bytes. The grammars that sudoers and sshd need are applied
// when the CLI compiles the grants documents.
func ValidCommand(s string) bool { return names.Text(s, 1, MaxCommand) }

func (c *checker) grants() error {
	for i, g := range c.d.Grants.All() {
		at := canon.PathIndex("grants", i)
		if !names.ValidAccount(g.As) {
			return refuseAt(canon.PathField(at, "as"), ErrName, "%s", quote(g.As))
		}
		if err := c.target(canon.PathField(at, "on"), g.On); err != nil {
			return err
		}
		if err := c.grant(at, g); err != nil {
			return err
		}
	}
	return nil
}

// grant refuses a field that the grant's kind does not use, instead of ignoring it, so that no reader grants by a field
// that another reader ignores.
func (c *checker) grant(at string, g Grant) error {
	if g.Who == OwnerWho {
		if g.TTL != 0 || g.Command != "" || g.Approval != "" || g.Max != 0 || g.Envelope || g.Commands.Len() != 0 {
			return refuseAt(at, ErrInvalid, "is the owner's, which has only who, as and on")
		}
		return nil
	}
	if _, ok := c.d.Agents.Get(g.Who); !ok {
		return refuseAt(canon.PathField(at, "who"), ErrInvalid, "%s is neither %q nor an agent of the document", quote(g.Who), OwnerWho)
	}
	inRange := func(n, most uint64) bool { return n >= MinTTL && n <= most }
	switch {
	case g.Approval != "" && g.Approval != "required":
		return refuseAt(canon.PathField(at, "approval"), ErrInvalid, "%s (want \"required\" or none)", quote(g.Approval))
	case g.Approval == "required":
		if g.Envelope || g.TTL != 0 || g.Command != "" || g.Commands.Len() != 0 {
			return refuseAt(at, ErrInvalid, "needs approval, and has only who, as, on and max_s")
		}
		if !inRange(g.Max, MaxTTL) {
			return refuseAt(canon.PathField(at, "max_s"), ErrInvalid, "%d (want %d to %d)", g.Max, MinTTL, MaxTTL)
		}
	case g.Envelope:
		if g.As != names.RootAccount || g.Max != 0 || g.Command != "" {
			return refuseAt(at, ErrInvalid, "is an envelope, which is for as root and has no command or max_s")
		}
		if !inRange(g.TTL, MaxEnvelopeTTL) {
			return refuseAt(canon.PathField(at, "ttl_s"), ErrInvalid, "%d (want %d to %d for an envelope)", g.TTL, MinTTL, MaxEnvelopeTTL)
		}
		// A routine CA line on root with no command is a root shell for whoever holds the CA key.
		if g.Commands.Len() == 0 {
			return refuseAt(canon.PathField(at, "commands"), ErrInvalid, "an envelope lists at least 1 command")
		}
		for i, cmd := range g.Commands.All() {
			if !ValidCommand(cmd) {
				return refuseAt(canon.PathIndex(canon.PathField(at, "commands"), i), ErrName, "%s", quote(cmd))
			}
		}
	default:
		if g.Max != 0 || g.Commands.Len() != 0 {
			return refuseAt(at, ErrInvalid, "is routine, and has no max_s or commands")
		}
		if g.TTL != 0 && !ValidRoutineTTL(g.TTL) {
			return refuseAt(canon.PathField(at, "ttl_s"), ErrInvalid, "%d (want %d to %d)", g.TTL, MinTTL, MaxTTL)
		}
		if g.Command != "" && !ValidCommand(g.Command) {
			return refuseAt(canon.PathField(at, "command"), ErrName, "%s", quote(g.Command))
		}
		if _, ok := c.d.Roles.Get(g.As); !ok {
			return refuseAt(canon.PathField(at, "as"), ErrInvalid, "%s is no role of the document", quote(g.As))
		}
	}
	return nil
}

func (c *checker) delegations() error {
	d := c.d
	heldBy := map[string]string{}
	for e := range d.Delegations.All() {
		del, at := e.Value, canon.PathKey("delegations", e.Name)
		if !names.ValidDelegation(e.Name) {
			return refuseAt(at, ErrName, "not a delegation ID")
		}
		if q, n := del.Quorum, uint64(del.Keys.Len()); q < 1 || q > n || q > bundle.MaxThreshold { //nolint:gosec // Len is not negative
			return refuseAt(canon.PathField(at, "quorum"), ErrInvalid, "%d with %d keys (want 1 to the number of keys, and at most %d)", q, n, bundle.MaxThreshold)
		}
		if !validExpires(del.Expires) {
			return refuseAt(canon.PathField(at, "expires"), ErrInvalid, "%d is not a Unix time after 1970 and at most %d", del.Expires, MaxExpires)
		}
		if del.Host != "" {
			if err := c.hostDelegation(at, e.Name, del, heldBy); err != nil {
				return err
			}
		}
		if err := c.scope(canon.PathField(at, "scope"), del.Scope); err != nil {
			return err
		}
	}
	return nil
}

// hostDelegation holds a delegation that names its host to its checks and, when it accepts, adds del.Host to heldBy,
// which maps each host an earlier delegation named to its ID. The checks run in order so that a grammar breach is Name
// before the lookup can make it Invalid.
func (c *checker) hostDelegation(at, id string, del Delegation, heldBy map[string]string) error {
	hostAt := canon.PathField(at, "host")
	if !names.ValidLowerHost(del.Host) {
		return refuseAt(hostAt, ErrName, "not a host name in lower case")
	}
	if _, ok := c.d.Hosts.Get(del.Host); !ok {
		return refuseAt(hostAt, ErrInvalid, "%s is not the key of a host of the document", quote(del.Host))
	}
	if n := del.Keys.Len(); n != 1 {
		return refuseAt(canon.PathField(at, "keys"), ErrInvalid, "a delegation with a host has exactly 1 key, and this has %d", n)
	}
	scopeAt := canon.PathField(at, "scope")
	if k := del.Scope.Kinds; k.Len() != 1 || k.At(0) != "cert" {
		return refuseAt(canon.PathField(scopeAt, "kinds"), ErrInvalid, `a delegation with a host has exactly the kinds ["cert"]`)
	}
	if h := del.Scope.Hosts; h.Len() != 1 || h.At(0) != del.Host {
		return refuseAt(canon.PathField(scopeAt, "hosts"), ErrInvalid, "a delegation with a host has exactly the hosts [%s]", del.Host)
	}
	if other, taken := heldBy[del.Host]; taken {
		return refuseAt(hostAt, ErrInvalid, "%s is also the host of delegation %s", quote(del.Host), quote(other))
	}
	heldBy[del.Host] = id
	return nil
}

func (c *checker) scope(at string, s Scope) error {
	if s.Hosts.Len() == 0 || s.Kinds.Len() == 0 {
		return refuseAt(at, ErrInvalid, "hosts and kinds are required")
	}
	for i, k := range s.Kinds.All() {
		if k != "cert" && k != "policy" {
			return refuseAt(canon.PathIndex(canon.PathField(at, "kinds"), i), ErrInvalid, "unknown kind %s", quote(k))
		}
	}
	for i, h := range s.Hosts.All() {
		if err := c.target(canon.PathIndex(canon.PathField(at, "hosts"), i), h); err != nil {
			return err
		}
	}
	policyKind := canon.ListHas(s.Kinds, "policy")
	for i, a := range s.Accounts.All() {
		if !names.ValidAccount(a) || policyKind && names.RootAccountOnly(a) {
			return refuseAt(canon.PathIndex(canon.PathField(at, "accounts"), i), ErrName, "%s", quote(a))
		}
	}
	for i, a := range s.Agents.All() {
		if _, ok := c.d.Agents.Get(a); !ok {
			return refuseAt(canon.PathIndex(canon.PathField(at, "agents"), i), ErrInvalid, "%s is no agent of the document", quote(a))
		}
	}
	for i, cmd := range s.Commands.All() {
		if !ValidCommand(cmd) {
			return refuseAt(canon.PathIndex(canon.PathField(at, "commands"), i), ErrName, "%s", quote(cmd))
		}
	}
	if s.MaxTTL != 0 && (s.MaxTTL < MinTTL || s.MaxTTL > MaxTTL) {
		return refuseAt(canon.PathField(at, "max_ttl_s"), ErrInvalid, "%d (want %d to %d)", s.MaxTTL, MinTTL, MaxTTL)
	}
	return nil
}

// services holds each service to a URL and a pin, and the console's origin to a URL alone, each in the one spelling
// that pkg/svc writes, since 2 spellings of 1 origin would give 2 byte strings for 1 meaning.
func (c *checker) services() error {
	s := c.d.Services
	for _, one := range []struct{ name, urlField, url, pin, root string }{
		{"coordinator", "coordinator_url", s.CoordinatorURL, s.CoordinatorPin, s.CoordinatorRoot},
		{"ca", "ca_url", s.CAURL, s.CAPin, s.CARoot},
	} {
		if one.url == "" && one.pin == "" && one.root == "" {
			continue
		}
		sv, err := svc.New(one.url, one.pin, one.root, "")
		if err != nil {
			return refuseAt("services", ErrInvalid, "%s: %v", one.name, err)
		}
		if sv.URL() != one.url {
			return refuseAt(canon.PathField("services", one.urlField), ErrInvalid, "%s is not in its one spelling, %s", quote(one.url), quote(sv.URL()))
		}
	}
	if s.ConsoleURL != "" {
		if err := ValidConsoleURL(s.ConsoleURL); err != nil {
			return refuseAt(canon.PathField("services", "console_url"), ErrInvalid, "%v", err)
		}
	}
	return nil
}

// ValidConsoleURL is the rule of a console's origin, which a policy's console_url and a console token's site both
// follow: an origin that [svc.CanonicalURL] accepts, in the spelling that it writes, of at most [MaxConsoleURL] bytes.
// It returns why s breaks the rule, quoting s only clipped, and nil otherwise.
func ValidConsoleURL(s string) error {
	u, err := svc.CanonicalURL(s)
	if err != nil {
		return err
	}
	if len(s) > MaxConsoleURL {
		return fmt.Errorf("is %d bytes, over %d, the longest site that a console token names", len(s), MaxConsoleURL)
	}
	if u != s {
		return fmt.Errorf("%s is not in its one spelling, %s", quote(s), quote(u))
	}
	return nil
}

// vendor holds a vendor-run routine CA out of root and what reaches it, since an envelope or a routine grant whose
// role's account reaches root would give root to whoever holds the CA key. It refuses with the first of
// [Doc.VendorBreaches], and [RoutineAllows] calls it again so the CA's check of an ask gets the [MaxVendorRoutineTTL]
// bound from here.
func (c *checker) vendor() error {
	if !c.d.VendorOperated() {
		return nil
	}
	if breaches := c.d.VendorBreaches(c.d.RoutineCA != ""); len(breaches) > 0 {
		return breaches[0]
	}
	return nil
}

// VendorBreaches is every grant of d that is refused when the vendor holds the routine CA, 1 refusal per grant in grant
// order, each a [canon.FieldError] that wraps [ErrInvalid]. namesCA says d names a routine_ca, which holds routine
// lifetimes to [MaxVendorRoutineTTL], so a caller judging a document it is about to give a routine CA passes true.
func (d Doc) VendorBreaches(namesCA bool) []error {
	var breaches []error
	var reaching map[string]string
	for i, g := range d.Grants.All() {
		switch g.Kind() {
		case OwnerGrant, ApprovalGrant: // root comes from the owner or a per-request approval, under a key that the owner holds
		case EnvelopeGrant:
			breaches = append(breaches, refuseAt(canon.PathField(canon.PathIndex("grants", i), "envelope"), ErrInvalid, "an envelope, and the routine CA is run by the vendor, which gets none"))
		case RoutineGrant:
			if lifetime := cmp.Or(g.TTL, DefaultTTL); namesCA && lifetime > MaxVendorRoutineTTL {
				breaches = append(breaches, refuseAt(canon.PathField(canon.PathIndex("grants", i), "ttl_s"), ErrInvalid, "%d, and the routine CA is run by the vendor, whose certificates last at most %d", lifetime, MaxVendorRoutineTTL))
				continue
			}
			// A grant of a role that the document lacks, which grant refuses, has no account and so no root.
			r, ok := d.Roles.Get(g.As)
			if !ok {
				continue
			}
			if reaching == nil {
				reaching = d.rootReachingAnywhere()
			}
			if why, reaches := reaching[r.Account]; reaches {
				breaches = append(breaches, refuseAt(canon.PathField(canon.PathIndex("grants", i), "as"), ErrInvalid, "%s gives the account %s, which reaches root (%s), and the routine CA is run by the vendor", quote(g.As), quote(r.Account), why))
			}
		}
	}
	return breaches
}
