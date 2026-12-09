package policydoc

import (
	"bytes"
	"iter"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// MatchHost reports whether on, the target of a grant or a scope, covers the host name with entry h: "*" covers every
// host, a host name covers that host, and "tag:" and a tag cover each host that carries the tag.
func MatchHost(on, name string, h Host) bool {
	if on == "*" || on == name {
		return true
	}
	if tag, ok := strings.CutPrefix(on, "tag:"); ok {
		return canon.ListHas(h.Tags, tag)
	}
	return false
}

// seconds is n seconds as a duration. A document that [Parse] accepted holds no lifetime over [MaxTTL], so n is small.
func seconds(n uint64) time.Duration {
	return time.Duration(n) * time.Second //nolint:gosec // n is at most a day in a document that Parse accepted
}

func (d Doc) covers(on, host string) bool {
	h, ok := d.Hosts.Get(host)
	return ok && MatchHost(on, host, h)
}

// OwnerLogins returns the principals of the owner's own logins: account@server for each owner grant, with its as as the
// account, on each host that its on covers by [MatchHost]. It leaves out root@server where [Host.RootLogsIn] is false, and
// the result is sorted bytewise with each principal once, to compare with a certificate's principals as a set.
func OwnerLogins(d Doc) []string {
	var logins []string
	for e := range d.Hosts.All() {
		for _, g := range d.Grants.All() {
			if g.Kind() != OwnerGrant || !d.covers(g.On, e.Name) {
				continue
			}
			if g.As == names.RootAccount && !e.Value.RootLogsIn() {
				continue
			}
			logins = append(logins, g.As+"@"+e.Name)
		}
	}
	slices.Sort(logins)
	return slices.Compact(logins)
}

// RequestLimit is what a request for access may get: the longest certificate, the command it is bound to, and whether it
// is a role's routine login sent through approval.
type RequestLimit struct {
	Max     time.Duration
	Command string
	Role    bool
}

// LimitFor is the one rule for which grant covers agent's request: an approval grant of the account gives its max_s, and
// failing that a routine grant whose role has that account on host, with that very command, gives its ttl_s or
// [DefaultTTL]. A role counts by its account, never by its name, and the longest match decides.
func LimitFor(d Doc, agent, host, account, command string) (RequestLimit, bool) {
	h, ok := d.Hosts.Get(host)
	if agent == OwnerWho || !ok {
		return RequestLimit{}, false
	}
	if m, found := d.approvalMax(agent, host, h, account); found {
		return RequestLimit{Max: m}, true
	}
	var l RequestLimit
	found := false
	for g := range d.routineGrants(agent, host, h, account) {
		if g.Command != command {
			continue
		}
		if m := seconds(routineTTL(g)); m > l.Max {
			l = RequestLimit{Max: m, Command: g.Command, Role: true}
			found = true
		}
	}
	return l, found
}

// approvalMax is the longest max_s of agent's approval grants for account that cover host. A grant that counts here
// hides the routine grants of its account in [LimitFor] and in [RoutineCovers].
func (d Doc) approvalMax(agent, host string, h Host, account string) (time.Duration, bool) {
	var longest time.Duration
	for _, g := range d.Grants.All() {
		if g.Who == agent && g.Kind() == ApprovalGrant && g.As == account && MatchHost(g.On, host, h) {
			longest = max(longest, seconds(g.Max))
		}
	}
	return longest, longest > 0
}

func (d Doc) routineGrants(agent, host string, h Host, account string) iter.Seq[Grant] {
	return func(yield func(Grant) bool) {
		for _, g := range d.Grants.All() {
			if !d.routineOf(g, agent, account) || !MatchHost(g.On, host, h) {
				continue
			}
			if !yield(g) {
				return
			}
		}
	}
}

func (d Doc) routineOf(g Grant, agent, account string) bool {
	if g.Who != agent || g.Kind() != RoutineGrant {
		return false
	}
	// The global role's account is the one that every host has, since a host's own version of a role may replace it only
	// with the same account.
	r, ok := d.Roles.Get(g.As)
	return ok && r.Account == account
}

func routineTTL(g Grant) uint64 {
	if g.TTL == 0 {
		return DefaultTTL
	}
	return g.TTL
}

// RoutineCovers reports whether the routine CA may issue for agent, on host, as account with some command, the empty
// one included. An approval grant of the account hides its routine grants as in [LimitFor], and never an envelope
// grant.
func RoutineCovers(d Doc, agent, host, account string) bool {
	h, ok := d.Hosts.Get(host)
	if !ok {
		return false
	}
	if _, hidden := d.approvalMax(agent, host, h, account); !hidden {
		for range d.routineGrants(agent, host, h, account) {
			return true
		}
	}
	for g := range d.envelopeGrants(agent, host, account) {
		if g.Commands.Len() > 0 && g.TTL > 0 {
			return true
		}
	}
	return false
}

// RoutineAllows reports whether the routine CA may sign agent's ask for account, with command, on host, for ttl: a
// routine login that [LimitFor] gives allows up to its lifetime, and failing that an envelope grant allows root for a
// command it lists on a host with no root_account. The refusal wraps [ErrScope].
func RoutineAllows(d Doc, agent, host, account, command string, ttl time.Duration) error {
	l, ok := LimitFor(d, agent, host, account, command)
	longest := l.Max
	if !ok || !l.Role {
		longest, ok = d.envelopeFor(agent, host, account, command)
	}
	switch {
	case !ok:
		return refuse(ErrScope, "no routine or envelope grant gives %s the account %s on %s with the command %s", quote(agent), quote(account), quote(host), quote(command))
	case ttl <= 0 || ttl > longest:
		return refuse(ErrScope, "the grants allow certificates of at most %s", longest)
	}
	// This backs up the check in validate, so that a document that skipped Parse cannot give a vendor-held CA root.
	if err := (&checker{d: &d}).vendor(); err != nil {
		return refuse(ErrScope, "%v", err)
	}
	return nil
}

// envelopeFor is the longest ttl_s of agent's envelope grants on host whose as is account and whose commands hold
// command. A host with a root_account gives none: root can't log in there, so a certificate signed for it would open no
// line.
func (d Doc) envelopeFor(agent, host, account, command string) (time.Duration, bool) {
	var longest time.Duration
	for g := range d.envelopeGrants(agent, host, account) {
		if canon.ListHas(g.Commands, command) {
			longest = max(longest, seconds(g.TTL))
		}
	}
	return longest, longest > 0
}

// envelopeGrants yields none for a host that the document lacks or that has a root_account, where root can't log in.
func (d Doc) envelopeGrants(agent, host, account string) iter.Seq[Grant] {
	return func(yield func(Grant) bool) {
		h, ok := d.Hosts.Get(host)
		if !ok || !h.RootLogsIn() {
			return
		}
		for _, g := range d.Grants.All() {
			if g.Who == agent && g.Kind() == EnvelopeGrant && g.As == account && MatchHost(g.On, host, h) && !yield(g) {
				return
			}
		}
	}
}

// DelegationOf returns the ID of the delegation that lists key, and false when none does. Keys are compared by wire form,
// so the FIDO twin of a delegate's key, which shares its secret and not its encoding, is no delegate key, and neither is
// a nil key.
func (d Doc) DelegationOf(key ssh.PublicKey) (id string, ok bool) {
	if key == nil {
		return "", false
	}
	want := key.Marshal()
	for e := range d.Delegations.All() {
		for _, line := range e.Value.Keys.All() {
			if k, err := names.KeyLine(line); err == nil && bytes.Equal(k.Marshal(), want) {
				return e.Name, true
			}
		}
	}
	return "", false
}

// HostDelegation returns the ID of the delegation whose host is host, and false when none is or host is empty, because
// every ordinary delegation has an empty host. It judges neither the delegation's expiry nor its kinds, which are
// [Doc.CheckDelegation]'s.
func (d Doc) HostDelegation(host string) (id string, ok bool) {
	if host == "" {
		return "", false
	}
	for e := range d.Delegations.All() {
		if e.Value.Host == host {
			return e.Name, true
		}
	}
	return "", false
}

// IsAdminKey reports whether key is an admin key of d, the keys of [NamespaceKeys], compared by wire form, so the FIDO
// twin of an admin key is no admin key here, and neither is a nil key.
func (d Doc) IsAdminKey(key ssh.PublicKey) bool {
	return key != nil && holdsEncoding(NamespaceKeys(d), key)
}

// HoldsSecret reports whether any key field of d, recovery keys and revoked host keys included, holds a key with the secret of
// key ([sshsig.SecretID]), so a key and its FIDO twin are 1 key here. A nil key is held by no document.
func (d Doc) HoldsSecret(key ssh.PublicKey) bool {
	if key == nil {
		return false
	}
	id := sshsig.SecretID(key)
	return slices.ContainsFunc(keyFieldLines(d), func(line string) bool { return secretID(line) == id })
}

// RevokesHostKey reports whether key is one of the `revoked_host_keys` of d, which no device trusts for any server, compared
// by wire form. It is the 1 test of that question, so that no site restates it.
func (d Doc) RevokesHostKey(key ssh.PublicKey) bool {
	if key == nil {
		return false
	}
	want := string(key.Marshal())
	for _, line := range d.RevokedHostKeys.All() {
		if encodingOf(line) == want {
			return true
		}
	}
	return false
}

// HoldsBreakGlass reports whether the `break_glass` of d holds a key with the secret of key, as [Doc.HoldsSecret] compares
// keys. A key in another field is held by [Doc.HoldsSecret] and not by this, which tells a caller that it has another role
// and so can't be added.
func (d Doc) HoldsBreakGlass(key ssh.PublicKey) bool {
	if key == nil {
		return false
	}
	id := sshsig.SecretID(key)
	for _, line := range d.BreakGlass.All() {
		if secretID(line) == id {
			return true
		}
	}
	return false
}

// CheckDelegation reports whether the delegation id can sign certificates at all: it exists, has not expired and has
// the cert kind. The refusal wraps [ErrExpired] or [ErrScope]. [DelegateCovers] runs it first, so a refusal here is the
// one it gives.
func CheckDelegation(d Doc, id string, now time.Time) error {
	del, ok := d.Delegations.Get(id)
	if !ok {
		return refuse(ErrScope, "no delegation %s", quote(id))
	}
	switch {
	case !now.Before(time.Unix(del.Expires, 0)):
		return refuseAt(canon.PathField(canon.PathKey("delegations", id), "expires"), ErrExpired, "%s has passed", time.Unix(del.Expires, 0).UTC().Format(time.RFC3339))
	case !canon.ListHas(del.Scope.Kinds, "cert"):
		return refuse(ErrScope, "delegation %s may not sign certificates", quote(id))
	}
	return nil
}

// DelegateCovers reports whether a request for agent as account on host lies inside the delegation id's authority:
// [CheckDelegation] passes, and the scope covers the host, the account and the agent. A service leaves a request this
// refuses out of every listing, and answers a call that names one as it answers an ID it does not hold. The refusal
// wraps [ErrExpired] or [ErrScope].
func DelegateCovers(d Doc, id, agent, host, account string, now time.Time) error {
	if err := CheckDelegation(d, id, now); err != nil {
		return err
	}
	del, _ := d.Delegations.Get(id)
	s := del.Scope
	switch {
	case !d.CoversHost(s.Hosts, host):
		return refuse(ErrScope, "delegation %s does not cover host %s", quote(id), quote(host))
	case !canon.ListHas(s.Accounts, account):
		return refuse(ErrScope, "delegation %s does not cover account %s", quote(id), quote(account))
	case !d.hasAgent(agent):
		return refuse(ErrScope, "%s is no agent of the document", quote(agent))
	case s.Agents.Len() > 0 && !canon.ListHas(s.Agents, agent):
		return refuse(ErrScope, "delegation %s does not cover agent %s", quote(id), quote(agent))
	}
	return nil
}

// DelegateAllows reports whether the delegation id may sign a certificate with these properties: [DelegateCovers], then
// the lifetime (the scope's max_ttl_s, or [MaxTTL]) ending before the delegation does, the force-command, and a command
// for an account that reaches root. The refusal wraps [ErrExpired] or [ErrScope].
func DelegateAllows(d Doc, id, agent, host, account, command string, ttl time.Duration, now time.Time) error {
	if err := DelegateCovers(d, id, agent, host, account, now); err != nil {
		return err
	}
	del, _ := d.Delegations.Get(id)
	s := del.Scope
	longest := seconds(MaxTTL)
	if s.MaxTTL != 0 {
		longest = seconds(s.MaxTTL)
	}
	switch {
	case ttl <= 0 || ttl > longest:
		return refuse(ErrScope, "delegation %s allows certificates of at most %s", quote(id), longest)
	case now.Add(ttl).After(time.Unix(del.Expires, 0)):
		return refuse(ErrScope, "delegation %s expires before a certificate of %s would", quote(id), ttl)
	case s.Commands.Len() > 0 && !canon.ListHas(s.Commands, command):
		return refuse(ErrScope, "delegation %s does not allow command %s", quote(id), quote(command))
	case command == "" && d.ReachesRoot(host, account):
		return refuse(ErrScope, "a certificate for %s reaches root, and carries no command", quote(account))
	}
	return nil
}

func (d Doc) CoversHost(targets List[string], host string) bool {
	for _, on := range targets.All() {
		if d.covers(on, host) {
			return true
		}
	}
	return false
}

func (d Doc) hasAgent(name string) bool {
	_, ok := d.Agents.Get(name)
	return ok
}

// RolesOn yields the roles of the document as host h has them, in the order of the document's roles: the host's own
// version of a role replaces the global one whole. A role that only the host names is not yielded.
func (d Doc) RolesOn(h Host) iter.Seq[Entry[Role]] {
	return func(yield func(Entry[Role]) bool) {
		for r := range d.Roles.All() {
			if own, ok := h.Roles.Get(r.Name); ok {
				r.Value = own
			}
			if !yield(r) {
				return
			}
		}
	}
}

// ReachesRoot reports whether account on host reaches root, by [Doc.RootReaching]. It is the 1 owner of that question for
// every reader of a policy.
func (d Doc) ReachesRoot(host, account string) bool {
	_, reaches := d.RootReaching(host)[account]
	return reaches
}

// RootReaching returns the accounts of host that reach root, each with the reason, by [names.RootReaching], the walk that
// pkg/bundle's grants documents use too, so that a certificate that [DelegateAllows] allows is not one that the host drops
// at render. Its seeds are the host's root account, the owner's own account on a host that has one, and accounts whose
// role holds a group that reaches root.
func (d Doc) RootReaching(host string) map[string]string {
	h, _ := d.Hosts.Get(host)
	return d.WalkRoot(h, append(DocumentSeeds(h), d.groupSeeds(h)...))
}

// rootReachingAnywhere returns the accounts that reach root on any host of the document or in the global roles, from the
// document alone. It leaves out the root-group seeds of [Doc.RootReaching], because a reader never reads that list, so a
// change to it never refuses a signed document.
func (d Doc) rootReachingAnywhere() map[string]string {
	all := d.WalkRoot(Host{}, nil)
	for h := range d.Hosts.All() {
		for account, why := range d.WalkRoot(h.Value, DocumentSeeds(h.Value)) {
			if _, done := all[account]; !done {
				all[account] = why
			}
		}
	}
	return all
}

func DocumentSeeds(h Host) []names.Seed {
	var seeds []names.Seed
	if h.RootAccount != "" {
		seeds = append(seeds, names.Seed{Account: h.RootAccount, Reason: "it is the root account"})
	}
	if owner := h.OwnerAccount(); owner != "" {
		seeds = append(seeds, names.Seed{Account: owner, Reason: "it is the break-glass account"})
	}
	return seeds
}

func (d Doc) groupSeeds(h Host) []names.Seed {
	var pairs []rootgroups.Pair
	for r := range d.RolesOn(h) {
		for _, g := range r.Value.Groups.All() {
			pairs = append(pairs, rootgroups.Pair{Account: r.Value.Account, Group: g})
		}
	}
	return rootgroups.Seeds(rootgroups.Unknown, pairs)
}

func (d Doc) WalkRoot(h Host, seeds []names.Seed) map[string]string {
	var roles []names.Role
	for r := range d.RolesOn(h) {
		walked := names.Role{Name: r.Name, Account: r.Value.Account, Sudo: r.Value.Sudo.Len() > 0}
		for u := range r.Value.SudoAs.All() {
			if u.Value.Len() > 0 {
				walked.RunsAs = append(walked.RunsAs, u.Name)
			}
		}
		roles = append(roles, walked)
	}
	return names.RootReaching(seeds, roles)
}
