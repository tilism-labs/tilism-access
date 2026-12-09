package helper

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/bundle/tie"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	gkAdminKeys = iota
	gkRecoveryKeys
	gkThreshold
	gkRootAccess
	gkApprovers
	gkRoutineCA
	gkHostCert
	gkReadKeys
	gkBreakGlass
	gkCoordinatorKeys
	gkAgents
	gkRoles
	gkAccounts
	gkExpiry
)

var grantsNouns = []string{"the admin keys", "the recovery keys", "the admin threshold", "root access", "the approvers",
	"the routine CA", "the host certificate", "the read keys", "the break-glass keys", "the coordinator's keys", "the agents",
	"the roles", "the accounts", "the expiry"}

func grantsNamesKeys(k int) bool {
	switch k {
	case gkAdminKeys, gkApprovers, gkRoutineCA, gkHostCert, gkReadKeys, gkBreakGlass, gkAgents:
		return true
	}
	return false
}

// bundleHead is a bundle of an accept, whose head names delegated even when it is false, as the goldens hold it.
type bundleHead struct {
	Server string `json:"server"`
	Head   struct {
		head
		Delegated bool `json:"delegated"`
	} `json:"head"`
}

type shownGrants struct {
	lines                []headline
	whatChanged, applies string
	details              []detail
	inFull               bool
	head                 head
}

func describeGrants(c *call, m message) (*decoded, error) {
	d, err := bundle.ParseDraft(bundle.KindGrants, m.message)
	if err != nil {
		return nil, refuse(toSignAnswer, "the grants document is refused: %v", err)
	}
	g, _ := d.DraftGrants()
	if c.Policy == nil {
		return nil, refuse(toSignAnswer, "the grants document is refused: this device holds no policy that it is the compile of")
	}
	p, err := openPolicy(*c.Policy)
	if err != nil {
		return nil, err
	}
	var base *head
	if b, ok := c.Bases[g.Server]; ok {
		base = &b
	}
	s, err := grantsShown(g, m.message, p, p, base, c.Now)
	if err != nil {
		return nil, refuse(toSignAnswer, "the grants document is refused: %v", err)
	}
	lines, reason := order(nil, s.lines)
	rows := append([]detail{{"what changed", s.whatChanged}, {"what this applies", s.applies}}, s.details...)
	out := signed(m, description{Reason: reason, Kind: "Grants", Headlines: lines, Details: rows})
	b := bundleHead{Server: g.Server}
	b.Head.head = s.head
	out.Bundles = []bundleHead{b}
	return out, nil
}

// grantsShown shows g, whose bytes are raw, with the policy it signs as tied and the stored baseline as before (nil for
// none). Under the stored policy itself, tied and before are 1 pointer.
func grantsShown(g bundle.Grants, raw []byte, tied, before *policydoc.Doc, base *head, now int64) (shownGrants, error) {
	if err := tie.Check(*tied, g); err != nil {
		return shownGrants{}, err
	}
	if g.Expires <= now {
		return shownGrants{}, errors.New("it expires at or before the helper's clock")
	}
	var b *bundle.Grants
	if base != nil {
		stored, err := storedGrants(*base, g)
		if err != nil {
			return shownGrants{}, err
		}
		b = &stored
	}
	sum := sha256.Sum256(raw)
	s := shownGrants{head: head{Version: g.Version, Hash: sum, Document: raw}}
	against, position := baseOf(g, b, base)
	s.inFull = against == nil
	r := grantsReport(against, g)
	server := escape(g.Server)
	s.applies = "This applies version " + strconv.FormatUint(g.Version, 10) + " of the access rules for server " + server + position
	s.lines = grantsLines(g, against, b != nil, r, tied, before)
	if against != nil {
		s.whatChanged = grantsChanges(r, *against, g)
	} else {
		s.whatChanged = "Nothing is stored on this Mac to compare it with, so everything in it is new."
		if b != nil {
			s.whatChanged = "Nothing stored on this Mac is what it follows or replaces, so everything in it is new."
		}
		s.whatChanged += countedNotes(" It brings in ", "key", "keys", r.texts(added, inList, inRecovery)) +
			countedNotes(" It opens ", "way in to an account that reaches root", "ways in to accounts that reach root",
				r.texts(flagged, inList, inRecovery))
	}
	s.details = []detail{{"tenant", accountName(g.Tenant)}, {"server", server}, {"version", strconv.FormatUint(g.Version, 10)}}
	if against != nil {
		s.details = append(s.details, detail{"stored version", strconv.FormatUint(against.Version, 10)})
	}
	confirm, cert := "none", "none"
	if g.ConfirmBy != 0 {
		confirm = moment(g.ConfirmBy)
	}
	if g.HostCert != "" {
		cert = "certifies the key " + keyText(certifiedKey(g))
	} else if g.HostCertKeep {
		cert = keptCert
	}
	s.details = append(s.details, detail{"expires", moment(g.Expires)}, detail{"confirm by", confirm},
		detail{"routine CA run by", vendor(g.VendorOperated())}, detail{"host certificate", cert},
		detail{"document hash", "sha256:" + hex.EncodeToString(sum[:])})
	s.details = append(s.details, r.details()...)
	return s, nil
}

// storedGrants opens the stored base of g's server: its bytes are its hash, it parses, and it is the version stored, of
// g's tenant and server.
func storedGrants(h head, g bundle.Grants) (bundle.Grants, error) {
	if sha256.Sum256(h.Document) != h.Hash {
		return bundle.Grants{}, errors.New("the stored grants document's bytes are not its hash")
	}
	d, err := bundle.ParseDraft(bundle.KindGrants, h.Document)
	if err != nil {
		return bundle.Grants{}, fmt.Errorf("the stored grants document is refused: %w", err)
	}
	b, _ := d.DraftGrants()
	if b.Version != h.Version || b.Tenant != g.Tenant || b.Server != g.Server {
		return bundle.Grants{}, errors.New("the stored grants document is not the version stored, or not of this tenant and server")
	}
	return b, nil
}

// baseOf is g's base, or nil when g is shown in full, and the end of the "what this applies" line. b is the stored base
// that h holds, and both are nil when none is stored.
func baseOf(g bundle.Grants, b *bundle.Grants, h *head) (*bundle.Grants, string) {
	if b == nil || h == nil {
		return nil, ", in full, because no access rules for this server are stored here to compare them with."
	}
	v := strconv.FormatUint(b.Version, 10)
	samePlace := g.Previous != "" && g.Previous == b.Previous && g.Version == b.Version
	switch {
	case g.Previous == "sha256:"+hex.EncodeToString(h.Hash[:]):
		return b, ", which follows the stored version " + v + "."
	case !samePlace:
		return nil, ", in full, because the stored version " + v + " is neither the document that it follows nor one that it " +
			"replaces, so there is nothing to compare it with."
	case h.Delegated:
		return b, ", which replaces the stored delegated version " + v + ", because it has that version and follows the same document."
	}
	return nil, ", in full, because the stored version " + v + " is an owner document, which has this version and follows " +
		"the same document but is not replaced by it, so there is nothing to compare it with."
}

func vendor(operated bool) string {
	if operated {
		return "the vendor"
	}
	return "the customer"
}

const keptCert = "the host keeps serving the certificate it has"

func countedNotes(start, singular, plural string, items []string) string {
	if len(items) == 0 {
		return ""
	}
	return start + counted(len(items), singular, plural) + ": " + sentenceList(items) + "."
}

func grantsChanges(r *report, base, g bundle.Grants) string {
	v := strconv.FormatUint(base.Version, 10)
	s := "Nothing differs from the stored version " + v + "."
	if !r.isEmpty() {
		s = "Compared with the stored version " + v + ", this changes " + sentenceList(r.clauses()) + "."
	}
	recovery := r.recovery()
	if recovery == "" && base.AdminThreshold != g.AdminThreshold && base.RecoveryKeys.Len() > 0 {
		recovery = " This change of the admin threshold needs a recovery key's signature."
	}
	return s + recovery + r.naming(added, " It adds ", ".") + r.naming(removed, " It removes ", ".") +
		r.naming(flagged, " It flags ", " as reaching root.")
}

func certifiedKey(g bundle.Grants) string {
	if g.HostCert == "" {
		return ""
	}
	c, err := bundle.HostCert(g.HostCert)
	if err != nil {
		panic("helper: a parsed grants document holds a host certificate that does not parse: " + err.Error())
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.Key)))
}

func grantsReport(base *bundle.Grants, g bundle.Grants) *report {
	r := &report{nouns: grantsNouns, namesAdded: grantsNamesKeys, namesRemoved: grantsNamesKeys}
	o := bundle.Grants{}
	if base != nil {
		o = *base
		if o.VendorOperated() != g.VendorOperated() {
			r.push(gkRoutineCA, changed, "routine CA operator", "from "+vendor(o.VendorOperated())+" to "+vendor(g.VendorOperated()))
		}
	}
	recovery := byWire(append(items(o.RecoveryKeys), items(g.RecoveryKeys)...))
	admins := func(d bundle.Grants) []string {
		return slices.DeleteFunc(items(d.AdminKeys), func(l string) bool { _, ok := recovery[wire(l)]; return ok })
	}
	pushIdentities(r, gkAdminKeys, "admin key", admins(o), admins(g))
	pushNumber(r, gkThreshold, "admin threshold", o.AdminThreshold, g.AdminThreshold)
	pushRecovery(r, gkRecoveryKeys, items(o.RecoveryKeys), items(g.RecoveryKeys))
	pushIdentities(r, gkReadKeys, "read key", items(o.ReadKeys), items(g.ReadKeys))
	pushIdentities(r, gkBreakGlass, "break-glass key", items(o.BreakGlass), items(g.BreakGlass))
	pushSingle(r, gkRoutineCA, "routine CA key", o.RoutineCA, o.RoutineCA != "", g.RoutineCA, g.RoutineCA != "", keyShown)
	r.nameKeyChanges(gkRoutineCA, "routine CA key", nonEmpty(o.RoutineCA), nonEmpty(g.RoutineCA))
	pushSingle(r, gkCoordinatorKeys, "narrowing key", o.NarrowingKey, o.NarrowingKey != "", g.NarrowingKey, g.NarrowingKey != "", keyShown)
	pushIdentities(r, gkCoordinatorKeys, "sync key", items(o.SyncKeys), items(g.SyncKeys))
	pushNumber(r, gkCoordinatorKeys, "sync hours", o.RoutineSyncHours, g.RoutineSyncHours)
	reportRoot(r, o, g)
	w, n := byName(o.Delegations), byName(g.Delegations)
	nameKeysByName(r, gkApprovers, "approver key", w, n, func(d bundle.Delegation) []string { return items(d.Keys) })
	pushNamed(r, gkApprovers, "approver", w, n, approverShown)
	cw, cn := certifiedKey(o), certifiedKey(g)
	pushSingle(r, gkHostCert, "host certificate key", cw, cw != "", cn, cn != "", keyShown)
	r.nameKeyChanges(gkHostCert, "host certificate key", nonEmpty(cw), nonEmpty(cn))
	if o.HostCertKeep != g.HostCertKeep {
		r.push(gkHostCert, map[bool]action{true: added, false: removed}[g.HostCertKeep], "host certificate kept", keptCert)
	}
	aw, an := byName(o.Agents), byName(g.Agents)
	nameKeysByName(r, gkAgents, "agent key", aw, an, func(a bundle.Agent) []string { return items(a.Keys) })
	pushNamed(r, gkAgents, "agent", aw, an, shown[bundle.Agent]{
		func(a bundle.Agent) string { return "keys " + keyTexts(items(a.Keys)) },
		func(a, b bundle.Agent) []string {
			return differing(diff{"keys", !maps.Equal(secrets(items(a.Keys)), secrets(items(b.Keys)))})
		},
	})
	pushNamed(r, gkRoles, "role", roles(o), roles(g), roleShown)
	pushNamed(r, gkAccounts, "account", byName(o.Accounts), byName(g.Accounts), accountShown)
	if o.Expires != 0 && o.Expires != g.Expires {
		r.push(gkExpiry, changed, "expiry", moment(o.Expires)+" to "+moment(g.Expires))
	}
	r.sort()
	return r
}

func nameKeysByName[T any](r *report, k int, label string, was, now map[string]T, keys func(T) []string) {
	for _, name := range unionNames(was, now) {
		r.nameKeyChanges(k, label, keys(was[name]), keys(now[name]))
	}
}

func unionNames[T any](a, b map[string]T) []string {
	return slices.Compact(slices.Sorted(func(yield func(string) bool) {
		for _, m := range []map[string]T{a, b} {
			for k := range m {
				if !yield(k) {
					return
				}
			}
		}
	}))
}

func keyTexts(lines []string) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = keyText(l)
	}
	return strings.Join(out, ", ")
}

func roles(g bundle.Grants) map[string]policydoc.Role {
	m := map[string]policydoc.Role{}
	for e := range g.Roles.All() {
		m[e.Name] = policydoc.Role(e.Value)
	}
	return m
}

func nameList(l []string) string { return listOr(escaped(l), "none") }

func listsEqual[T comparable](a, b canon.List[T]) bool { return slices.Equal(items(a), items(b)) }

var approverShown = shown[bundle.Delegation]{
	func(d bundle.Delegation) string {
		hosts := items(d.Scope.Hosts)
		for i, h := range hosts {
			hosts[i] = target(h)
		}
		return fieldsText("keys", keyTexts(items(d.Keys)), "quorum", strconv.FormatUint(d.Quorum, 10), "expires",
			moment(d.Expires), "hosts", listOr(hosts, "none"), "kinds", nameList(items(d.Scope.Kinds)), "accounts",
			nameList(items(d.Scope.Accounts)))
	},
	func(a, b bundle.Delegation) []string {
		return differing(diff{"keys", !maps.Equal(secrets(items(a.Keys)), secrets(items(b.Keys)))},
			diff{"quorum", a.Quorum != b.Quorum}, diff{"expires", a.Expires != b.Expires},
			diff{"hosts", !listsEqual(a.Scope.Hosts, b.Scope.Hosts)}, diff{"kinds", !listsEqual(a.Scope.Kinds, b.Scope.Kinds)},
			diff{"accounts", !listsEqual(a.Scope.Accounts, b.Scope.Accounts)})
	},
}

func lineText(l bundle.Line) string {
	command := "no forced command"
	if l.Command != "" {
		command = "command " + quoteText(l.Command)
	}
	return fieldsText("ca", escape(l.CA), "principal", escape(l.Principal)) + ", " + command + ", from " + addresses(l.From)
}

var accountShown = shown[bundle.Account]{
	func(a bundle.Account) string {
		var lines, delegated []string
		for _, l := range a.Bounded.All() {
			lines = append(lines, lineText(l))
		}
		for e := range a.Delegated.All() {
			delegated = append(delegated, escape(e.Name)+": "+nameList(items(e.Value)))
		}
		return fieldsText("admin principals", nameList(items(a.AdminPrincipals)), "routine principals",
			nameList(items(a.RoutinePrincipals)), "bounded lines", cmp.Or(strings.Join(lines, "; "), "none"), "delegated principals",
			cmp.Or(strings.Join(delegated, "; "), "none"))
	},
	func(a, b bundle.Account) []string {
		delegated := func(x bundle.Account) map[string]string {
			m := map[string]string{}
			for e := range x.Delegated.All() {
				m[e.Name] = strings.Join(items(e.Value), "\x00")
			}
			return m
		}
		return differing(diff{"admin principals", !listsEqual(a.AdminPrincipals, b.AdminPrincipals)},
			diff{"routine principals", !listsEqual(a.RoutinePrincipals, b.RoutinePrincipals)},
			diff{"bounded lines", !listsEqual(a.Bounded, b.Bounded)},
			diff{"delegated principals", !maps.Equal(delegated(a), delegated(b))})
	},
}
