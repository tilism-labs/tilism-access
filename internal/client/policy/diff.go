package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Change is 1 line of the decoded difference between the head and the next policy, where Gone says what the head had and
// the next policy lacks. Widens says that the next policy gives what the head did not, which needs the owner's signature,
// and anything not found in the head counts as more unless [Diff] knows it as a narrowing.
type Change struct {
	Words  string
	Gone   bool
	Widens bool
}

func (c Change) String() string {
	switch {
	case c.Gone:
		return "- " + c.Words
	case c.Widens:
		return "+ " + c.Words + "   (widens access)"
	}
	return "+ " + c.Words
}

// ErrUndescribed is [Diff]'s refusal of a next policy that differs from the head in a field that no line of the diff reports.
var ErrUndescribed = errors.New("this policy changes a field that this version of Tilism Access can't show you, so update Tilism Access and run publish again")

// ErrTenantChanged is [Diff]'s refusal of a next policy of another tenant than the head's. No line shows a tenant, so a
// difference is not a change that a newer tilism could show.
var ErrTenantChanged = errors.New("this policy's tenant differs from this device's account, so it can't be published from here")

// Verbatim quotes the whole value, so the owner sees all of what they sign and [strconv.Quote] keeps control characters off
// the terminal. Use it and not [canon.Quote] for document text, because canon.Quote clips at 32 bytes and would hide the tail
// of a root command.
func Verbatim(s string) string { return strconv.Quote(s) }

type fact struct {
	words   string
	kind    string
	subject string
	value   any
	narrows func(old any) bool
}

// facts are the facts of 1 document by identity. The identity holds whole values and not the words, which clip them, so a
// changed value that the words leave out is still a different fact, and so a widening.
type facts map[string]fact

// collector collects facts. An identity is made of an item's canonical encoding and never of a print of it, because a
// print joins the items of a list with spaces and so gives 2 different command lists 1 identity.
type collector struct {
	facts facts
	err   error
}

func newCollector() *collector { return &collector{facts: facts{}} }

// put adds a fact whose identity is its kind and its quoted parts, so that no print can give 2 parts and 1 part with a space
// the same identity.
func (b *collector) put(words, kind string, parts ...string) {
	b.facts[partsIdentity(kind, parts)] = fact{words: words, kind: kind}
}

func partsIdentity(kind string, parts []string) string {
	id := kind
	for _, p := range parts {
		id += " " + strconv.Quote(p)
	}
	return id
}

// limiting adds the coordinator's key key, of kind, which can only hold off a drop or take access away and never grants, so
// its addition is never a widening. Every publish that names servers takes these keys from the coordinator, so a rotation
// that counted as a widening would teach the owner to ignore the count.
func (b *collector) limiting(words, kind, key string) {
	b.facts[partsIdentity(kind, []string{key})] = fact{words: words + ", which can delay or deny access and grants none", kind: kind, narrows: grantsNothing}
}

func grantsNothing(any) bool { return true }

func (b *collector) identity(kind, name string, v any) string {
	raw, err := canon.Encode(v)
	if err != nil && b.err == nil {
		b.err = err
	}
	return fmt.Sprintf("%s %q %s", kind, name, raw)
}

func (b *collector) item(words, kind, name string, v any) {
	b.facts[b.identity(kind, name, v)] = fact{words: words, kind: kind}
}

// ordered adds an item whose changed version may narrow it. rest is v with the fields that narrows orders cleared, so that a
// field that is added to the type can't take part in a narrowing.
func ordered[T any](b *collector, words, kind, name string, v T, rest func(T) T, narrows func(old, now T) bool) {
	b.facts[b.identity(kind, name, v)] = fact{
		words: words, kind: kind, subject: b.identity(kind, name, rest(v)), value: v,
		narrows: func(old any) bool { o, ok := old.(T); return ok && narrows(o, v) },
	}
}

// Diff is what the next policy changes against the head, in the order that the owner reads it. A next policy that differs
// from the head in a field that the lines don't cover is refused with [ErrUndescribed], so that the owner never signs a
// change that was not shown.
func Diff(head, next policydoc.Doc) ([]Change, error) {
	if err := described(head, next); err != nil {
		return nil, err
	}
	hadSettings, err := settings(head)
	if err != nil {
		return nil, err
	}
	nowSettings, err := settings(next)
	if err != nil {
		return nil, err
	}
	out := delta("", hadSettings, nowSettings)
	had, _ := grantsOf(head)
	now, err := grantsOf(next)
	if err != nil {
		return nil, err
	}
	servers := map[string]bool{}
	for _, d := range []policydoc.Doc{head, next} {
		for h := range d.Hosts.All() {
			servers[h.Name] = true
		}
	}
	for _, server := range slices.Sorted(maps.Keys(servers)) {
		hadGives, err := gives(had[server])
		if err != nil {
			return nil, err
		}
		nowGives, err := gives(now[server])
		if err != nil {
			return nil, err
		}
		out = append(out, delta(server+": ", hadGives, nowGives)...)
	}
	if h, n := head.AdminThreshold, next.AdminThreshold; h != n {
		out = append(out, Change{Words: fmt.Sprintf("a key change needs %d of your admin keys, and the head needs %d", n, h), Widens: n < h})
	}
	if h, n := head.RoutineSyncHours, next.RoutineSyncHours; h != n {
		out = append(out, Change{Words: fmt.Sprintf("routine access is kept %s without a verified sync, and the head keeps it %s", hoursWords(n), hoursWords(h)), Widens: h > 0 && (n == 0 || n > h)})
	}
	out = append(out, consoleChange(head, next)...)
	return append(out, revokedHostKeyChanges(head, next)...), nil
}

// consoleChange is the line for a move of the console URL, which says that the change needs a recovery key's signature when
// the head has a recovery key. A console that is set or moved widens, because devices sign a browser in to it.
func consoleChange(head, next policydoc.Doc) []Change {
	h, n := head.Services.ConsoleURL, next.Services.ConsoleURL
	if h == n {
		return nil
	}
	words := fmt.Sprintf("the console moves from %s to %s, which devices open to sign a browser in", consoleWords(h), consoleWords(n))
	if len(head.RecoveryKeys()) > 0 {
		words += ", and this change needs a recovery key's signature"
	}
	return []Change{{Words: words + ". " + consoleMoveCost(n), Widens: n != ""}}
}

// ConsoleMoveWarning is what a move of the console to another address costs the owner, shown by every description of a policy
// whose console_url is set and differs from the head's. The decoder says the same 2 sentences.
const ConsoleMoveWarning = "Passkeys work only at the address where they were made, so every passkey must be added again at the new address. " +
	"If you sign in with Google, GitHub or Apple, that sign-in works at the new address only once your coordination service has registered it with them."

// ConsoleRemovedWarning is what a move that drops console_url costs the owner, in place of [ConsoleMoveWarning]. The decoder
// says the same 2 sentences.
const ConsoleRemovedWarning = "Your account no longer names a Console, so every session in the Console ends. " +
	"Passkeys work only at the address where they were made, so every passkey must be added again once your account names a Console again."

func consoleMoveCost(next string) string {
	if next == "" {
		return ConsoleRemovedWarning
	}
	return ConsoleMoveWarning
}

func consoleWords(u string) string {
	if u == "" {
		return "none"
	}
	return Verbatim(u)
}

// revokedHostKeyChanges names each host key that next revokes or no longer revokes, by key identity, so that a key whose
// comment changes is neither. A drop trusts a stolen host key again, so it widens and needs the head's threshold.
func revokedHostKeyChanges(head, next policydoc.Doc) []Change {
	var out []Change
	for _, k := range policydoc.DroppedRevokedHostKeys(next, head) {
		out = append(out, Change{Words: "the host key " + fingerprint(k) + " is revoked, so no device trusts it for any server"})
	}
	for _, k := range policydoc.DroppedRevokedHostKeys(head, next) {
		out = append(out, Change{Words: fmt.Sprintf("the host key %s is no longer revoked, so devices trust it again, which needs %d of your admin keys, the head's threshold",
			fingerprint(k), head.AdminThreshold), Widens: true})
	}
	return out
}

// described sets each field of next that [Diff] reports to the head's, so that what is left to differ is a field that no line
// reports. The tenant is such a field, because no line shows it.
func described(head, next policydoc.Doc) error {
	next.AdminKeys, next.AdminThreshold, next.ReadKeys = head.AdminKeys, head.AdminThreshold, head.ReadKeys
	next.RoutineCA, next.RoutineCAOperator, next.CAHost = head.RoutineCA, head.RoutineCAOperator, head.CAHost
	next.NarrowingKey, next.SyncKeys, next.RoutineSyncHours, next.BreakGlass = head.NarrowingKey, head.SyncKeys, head.RoutineSyncHours, head.BreakGlass
	next.Hosts, next.Agents, next.Roles, next.Grants, next.Delegations = head.Hosts, head.Agents, head.Roles, head.Grants, head.Delegations
	next.Services, next.RevokedHostKeys = head.Services, head.RevokedHostKeys
	same, err := Unchanged(head, next)
	switch {
	case err != nil:
		return err
	case !same && head.Tenant != next.Tenant:
		return ErrTenantChanged
	case !same:
		return ErrUndescribed
	}
	return nil
}

func hoursWords(h uint64) string {
	if h == 0 {
		return "for ever"
	}
	return fmt.Sprintf("for %d hours", h)
}

// delta is the changes from had to now. An addition widens, because a fact that the head lacks is access that the owner did
// not sign before, unless its narrows rule holds of nil or of a fact of the same subject that is gone.
func delta(prefix string, had, now facts) []Change {
	var out []Change
	gone := map[string][]fact{}
	for _, id := range slices.Sorted(maps.Keys(had)) {
		if _, ok := now[id]; !ok {
			f := had[id]
			out = append(out, Change{Words: prefix + f.words, Gone: true})
			if f.subject != "" {
				gone[f.subject] = append(gone[f.subject], f)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(now)) {
		if _, ok := had[id]; ok {
			continue
		}
		f := now[id]
		narrowed := f.narrows != nil && (f.narrows(nil) || slices.ContainsFunc(gone[f.subject], func(old fact) bool { return f.narrows(old.value) }))
		out = append(out, Change{Words: prefix + f.words, Widens: !narrowed})
	}
	return out
}

func grantsOf(d policydoc.Doc) (map[string]bundle.Grants, error) {
	docs, found := CompileGrants(fileOf(d), d, nil)
	for _, f := range found {
		if !f.Warning {
			return nil, fmt.Errorf("the access rules of this policy do not compile: %s", f.Message)
		}
	}
	out := make(map[string]bundle.Grants, len(docs))
	for _, h := range docs {
		out[h.Server] = h.Grants
	}
	return out, nil
}

// settings are everything that the policy holds in its own fields, bar the threshold, the sync hours, the revoked host keys and the console
// URL, which are [Diff]'s, and the chain fields, which are no access.
func settings(d policydoc.Doc) (facts, error) {
	b := newCollector()
	for _, k := range d.AdminKeys.All() {
		b.item("the admin key "+Verbatim(k.Label)+" ("+Verbatim(k.Kind)+", "+fingerprint(k.Key)+")", "admin", "", k)
	}
	for _, k := range d.ReadKeys.All() {
		ordered(b, readKeyWords(k), "read", "", k, readRest, readNarrows)
	}
	for _, k := range d.BreakGlass.All() {
		b.put("the emergency key "+fingerprint(k), "emergency", k)
	}
	for _, k := range d.SyncKeys.All() {
		b.limiting("the coordination service's sync key "+fingerprint(k), "sync", k)
	}
	if d.NarrowingKey != "" {
		b.limiting("the coordination service's narrowing key "+fingerprint(d.NarrowingKey), "narrowing", d.NarrowingKey)
	}
	if d.RoutineCA != "" {
		b.put("the routine CA "+fingerprint(d.RoutineCA)+", run by "+cmp.Or(d.RoutineCAOperator, "the vendor"), "ca", d.RoutineCA, d.RoutineCAOperator)
	}
	if c := d.CAHost; c != (policydoc.CAHost{}) {
		holder := "the machine " + Verbatim(c.Name)
		if c.Name == names.HostedCAHost {
			holder = "Tilism Access's hosted CA"
		}
		b.item(holder+" runs the routine CA, and its relay key is "+fingerprint(c.RelayKey), "cahost", "", c)
	}
	s := d.Services
	s.ConsoleURL = ""
	if s != (policydoc.Services{}) {
		b.item(fmt.Sprintf("the services: coordination service %s %s with the root %s, CA %s %s with the root %s",
			Verbatim(s.CoordinatorURL), Verbatim(s.CoordinatorPin), rootWords(s.CoordinatorRoot), Verbatim(s.CAURL), Verbatim(s.CAPin), rootWords(s.CARoot)), "services", "", s)
	}
	for h := range d.Hosts.All() {
		b.item(hostFactWords(h.Name, h.Value), "host", h.Name, h.Value)
	}
	for a := range d.Agents.All() {
		from := "any address"
		if a.Value.From != "" {
			from = Verbatim(a.Value.From)
		}
		b.item("the agent "+Verbatim(a.Name)+" with the key "+fingerprint(a.Value.Key)+", from "+from, "agent", a.Name, a.Value)
	}
	for r := range d.Roles.All() {
		ordered(b, roleWords(r.Name, r.Value), "role", r.Name, r.Value, roleRest, roleNarrows)
	}
	for _, g := range d.Grants.All() {
		ordered(b, fmt.Sprintf("the grant to %s as %s on %s: ttl %d, command %s, approval %s, up to %d s, envelope %t, commands %s",
			Verbatim(g.Who), Verbatim(g.As), Verbatim(g.On), g.TTL, Verbatim(g.Command), Verbatim(g.Approval), g.Max, g.Envelope, joined(g.Commands)), "grant", "", g, grantRest, grantNarrows)
	}
	for c := range d.Delegations.All() {
		words := fmt.Sprintf("the delegate %s: %d of the keys %s, until %s, signing %s on %s for the accounts %s, the agents %s and the commands %s, up to %d s",
			Verbatim(c.Name), c.Value.Quorum, fingerprints(c.Value.Keys), time.Unix(c.Value.Expires, 0).UTC().Format(time.RFC3339), joined(c.Value.Scope.Kinds),
			joined(c.Value.Scope.Hosts), joined(c.Value.Scope.Accounts), joined(c.Value.Scope.Agents), joined(c.Value.Scope.Commands), c.Value.Scope.MaxTTL)
		if c.Value.Host != "" {
			words += ", held by the host " + Verbatim(c.Value.Host)
		}
		ordered(b, words, "delegate", c.Name, c.Value, delegateRest, delegateNarrows)
	}
	return b.facts, b.err
}

func rootWords(pem string) string {
	if pem == "" {
		return "none"
	}
	return Verbatim(policydoc.Hash([]byte(pem)))
}

func hostFactWords(name string, h policydoc.Host) string {
	return fmt.Sprintf("the host %s, reached as %s on port %d, with the names %s, the addresses %s and the tags %s, strict %t, sudo %t, root account %s and %s",
		Verbatim(name), Verbatim(h.Target), h.Port, joined(h.Names), joined(h.Addrs), joined(h.Tags), h.Strict, h.Sudo, Verbatim(h.RootAccount), ownRolesWords(h.Roles))
}

func ownRolesWords(roles policydoc.Entries[policydoc.Role]) string {
	if roles.Len() == 0 {
		return "no roles of its own"
	}
	var parts []string
	for r := range roles.All() {
		parts = append(parts, roleWords(r.Name, r.Value))
	}
	return "the roles of its own: " + strings.Join(parts, "; ")
}

func roleWords(name string, r policydoc.Role) string {
	var sudoAs []string
	for u := range r.SudoAs.All() {
		sudoAs = append(sudoAs, Verbatim(u.Name)+": "+joined(u.Value))
	}
	return fmt.Sprintf("the role %s for the account %s: groups %s, root commands %s, commands as other users %s",
		Verbatim(name), Verbatim(r.Account), joined(r.Groups), joined(r.Sudo), strings.Join(sudoAs, "; "))
}

// readKeyWords names a read key by its device, its key and its seal key. The seal key decides which device opens each invite's
// secret, so the line has to change when it does.
func readKeyWords(k policydoc.ReadKey) string {
	seal := "no seal key"
	if k.SealKey != "" {
		seal = "seal key " + sealFingerprint(k.SealKey)
	}
	return "the read key of " + Verbatim(k.Device) + " (" + fingerprint(k.Key) + ", " + seal + ")"
}

func sealFingerprint(s string) string {
	k, err := names.SealKey(s)
	if err != nil {
		return Verbatim(s)
	}
	sum := sha256.Sum256(k.Bytes())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func fingerprints(l canon.List[string]) string {
	parts := make([]string, 0, l.Len())
	for _, k := range l.All() {
		parts = append(parts, fingerprint(k))
	}
	return strings.Join(parts, ", ")
}

func fingerprint(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return Verbatim(line)
	}
	return ssh.FingerprintSHA256(k)
}

func gives(g bundle.Grants) (facts, error) {
	b := newCollector()
	for a := range g.Accounts.All() {
		for _, p := range a.Value.AdminPrincipals.All() {
			b.put("the admin login "+Verbatim(p), "admin", p)
		}
		for _, p := range a.Value.RoutinePrincipals.All() {
			b.put("the routine login "+Verbatim(p), "routine", p)
		}
		for _, l := range a.Value.Bounded.All() {
			b.put("the login "+Verbatim(l.Principal)+" by "+Verbatim(l.CA)+" with command "+Verbatim(l.Command)+" from "+Verbatim(l.From), "line", l.CA, l.Principal, l.Command, l.From)
		}
	}
	for r := range g.Roles.All() {
		acct := r.Value.Account
		for _, group := range r.Value.Groups.All() {
			b.put("account "+Verbatim(acct)+" in group "+Verbatim(group), "group", acct, group)
		}
		for _, command := range r.Value.Sudo.All() {
			b.put("account "+Verbatim(acct)+" may run "+Verbatim(command)+" as root", "sudo", acct, command)
		}
		for u := range r.Value.SudoAs.All() {
			for _, command := range u.Value.All() {
				b.put("account "+Verbatim(acct)+" may run "+Verbatim(command)+" as "+Verbatim(u.Name), "sudo-as", acct, u.Name, command)
			}
		}
	}
	for a := range g.Agents.All() {
		for _, key := range a.Value.Keys.All() {
			b.put("a key of agent "+Verbatim(a.Name), "agent", a.Name, key)
		}
	}
	for d := range g.Delegations.All() {
		ordered(b, delegationWords(d.Name, d.Value), "delegation", d.Name, d.Value, delegationRest, delegationNarrows)
	}
	if g.RootAccount != "" {
		b.put("root's access goes through the account "+Verbatim(g.RootAccount), "root", g.RootAccount)
	}
	if g.BreakGlassAccount != "" {
		b.put("the emergency keys sit on the account "+Verbatim(g.BreakGlassAccount), "emergency-account", g.BreakGlassAccount)
	}
	return b.facts, b.err
}

func delegationWords(name string, d bundle.Delegation) string {
	return fmt.Sprintf("the delegation %s: %d of %d keys, signing %s for the accounts %s until %s", Verbatim(name), d.Quorum, d.Keys.Len(),
		joined(d.Scope.Kinds), joined(d.Scope.Accounts), time.Unix(d.Expires, 0).UTC().Format(time.RFC3339))
}

func joined(l canon.List[string]) string {
	parts := make([]string, 0, l.Len())
	for _, s := range l.All() {
		parts = append(parts, Verbatim(s))
	}
	return strings.Join(parts, ", ")
}

func inside(old, now canon.List[string]) bool {
	for _, s := range now.All() {
		if !canon.ListHas(old, s) {
			return false
		}
	}
	return true
}

// bounded is [inside] for a list whose absence is no bound, so that dropping every item of it is a widening.
func bounded(old, now canon.List[string]) bool {
	return inside(old, now) && (now.Len() > 0 || old.Len() == 0)
}

// noMore reports whether a number of seconds is the same or shorter. 0 is the default or no limit, so it is never shorter,
// and nothing is shorter than it.
func noMore(old, now uint64) bool { return now == old || (now != 0 && old != 0 && now < old) }

func readRest(k policydoc.ReadKey) policydoc.ReadKey {
	k.SealKey = ""
	return k
}

// readNarrows holds that a read key that drops its seal key gives no more than it did, since the device then opens no seal. A
// seal key that is added or replaced is a widening, because an invite is sealed to whoever holds its private half.
func readNarrows(_, now policydoc.ReadKey) bool { return now.SealKey == "" }

func roleRest(r policydoc.Role) policydoc.Role {
	r.Groups, r.Sudo, r.SudoAs = policydoc.List[string]{}, policydoc.List[string]{}, policydoc.Entries[policydoc.List[string]]{}
	return r
}

func roleNarrows(old, now policydoc.Role) bool {
	for u := range now.SudoAs.All() {
		if o, ok := old.SudoAs.Get(u.Name); !ok || !inside(o, u.Value) {
			return false
		}
	}
	return inside(old.Groups, now.Groups) && inside(old.Sudo, now.Sudo)
}

func grantRest(g policydoc.Grant) policydoc.Grant {
	g.TTL, g.Max, g.Commands = 0, 0, policydoc.List[string]{}
	return g
}

func grantNarrows(old, now policydoc.Grant) bool {
	return noMore(old.TTL, now.TTL) && noMore(old.Max, now.Max) && bounded(old.Commands, now.Commands)
}

type bounds struct {
	keys, hosts, kinds, accounts, agents, commands canon.List[string]
	quorum, maxTTL                                 uint64
	expires                                        int64
}

func (n bounds) narrows(old bounds) bool {
	return n.expires <= old.expires && n.quorum >= old.quorum && noMore(old.maxTTL, n.maxTTL) &&
		inside(old.keys, n.keys) && inside(old.hosts, n.hosts) && inside(old.kinds, n.kinds) && inside(old.accounts, n.accounts) &&
		bounded(old.agents, n.agents) && bounded(old.commands, n.commands)
}

// delegateRest clears only the fields that narrow, so Host stays in the subject of a delegate: a delegation that changes
// its host is a removal and a widening addition, never a narrowing, because the host holds the key that signs for it.
func delegateRest(d policydoc.Delegation) policydoc.Delegation {
	none := policydoc.List[string]{}
	d.Keys, d.Quorum, d.Expires = none, 0, 0
	d.Scope.Hosts, d.Scope.Kinds, d.Scope.Accounts, d.Scope.Agents, d.Scope.Commands, d.Scope.MaxTTL = none, none, none, none, none, 0
	return d
}

func delegateNarrows(old, now policydoc.Delegation) bool {
	of := func(d policydoc.Delegation) bounds {
		s := d.Scope
		return bounds{d.Keys, s.Hosts, s.Kinds, s.Accounts, s.Agents, s.Commands, d.Quorum, s.MaxTTL, d.Expires}
	}
	return of(now).narrows(of(old))
}

func delegationRest(d bundle.Delegation) bundle.Delegation {
	none := bundle.List[string]{}
	d.Keys, d.Quorum, d.Expires = none, 0, 0
	d.Scope.Hosts, d.Scope.Kinds, d.Scope.Accounts = none, none, none
	return d
}

func delegationNarrows(old, now bundle.Delegation) bool {
	of := func(d bundle.Delegation) bounds {
		s := d.Scope
		return bounds{keys: d.Keys, hosts: s.Hosts, kinds: s.Kinds, accounts: s.Accounts, quorum: d.Quorum, expires: d.Expires}
	}
	return of(now).narrows(of(old))
}
