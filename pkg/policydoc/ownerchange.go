package policydoc

import (
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// ChangeAction is what an owner change does. Its zero value is no action, and no document holds a change that has it.
type ChangeAction uint8

const (
	ActionAgentRemove ChangeAction = iota + 1
	ActionAccessGive
	ActionAccessTake
	ActionCAServer
)

// Change is the part of an owner change that decides whether a policy holds it, in the names of the message's fields, so
// that this package needs no proto. TTL is the change's ttl_s in seconds, and 0 when the change carries none, which is the
// TTL of a [Grant] that writes no ttl_s.
type Change struct {
	Action ChangeAction
	Agent  string
	As     string
	On     List[string]
	TTL    uint64
	CAHost CAHost
}

// Holds reports whether d, a policy head that [Parse] accepted, holds c. The coordinator reads a change as
// REQUEST_STATE_APPROVED when its stored head holds it, and an owner's device builds and signs no change that its own
// verified head holds.
func Holds(d Doc, c Change) bool {
	switch c.Action {
	case ActionAgentRemove:
		return !d.hasAgent(c.Agent)
	case ActionAccessGive:
		return d.givesEach(c, d.roleAccount(c.As))
	case ActionAccessTake:
		return !d.reachesAny(c, d.roleAccount(c.As))
	case ActionCAServer:
		return d.CAHost.Name == c.CAHost.Name && names.SameKey(d.CAHost.RelayKey, c.CAHost.RelayKey)
	}
	return false
}

// Lack is the kind of name that an owner change's give names and a head lacks, which [Lacks] answers. It is no refusal
// of the format: the device and the coordinator each word it as their own refusal.
type Lack uint8

// The kinds of [Lack], in the order that [Lacks] checks them.
const (
	LacksNothing Lack = iota
	LacksAgent
	LacksRole
	LacksHost
)

// Lacks reports the first name that an access give of c names and d lacks: its agent ([LacksAgent]), its role
// ([LacksRole]) or a server of c.On ([LacksHost]), in that order. An entry "*" or "tag:T" names no server, and any other
// action is [LacksNothing]. It is the 1 rule by which the owner's device refuses to build a give and the coordinator
// refuses to post one.
func Lacks(d Doc, c Change) (Lack, string) {
	if c.Action != ActionAccessGive {
		return LacksNothing, ""
	}
	if !d.hasAgent(c.Agent) {
		return LacksAgent, c.Agent
	}
	if _, ok := d.Roles.Get(c.As); !ok {
		return LacksRole, c.As
	}
	for _, on := range c.On.All() {
		if on == "*" || strings.HasPrefix(on, "tag:") {
			continue
		}
		if _, ok := d.Hosts.Get(on); !ok {
			return LacksHost, on
		}
	}
	return LacksNothing, ""
}

// roleAccount is the account of d's role as, and "" when d has no such role. [Parse] refuses a role whose account is "",
// so a head with no role as holds no give and every take.
func (d Doc) roleAccount(as string) string {
	r, _ := d.Roles.Get(as)
	return r.Account
}

func (d Doc) givesEach(c Change, account string) bool {
	for _, on := range c.On.All() {
		if !d.gives(c, account, on) {
			return false
		}
	}
	return true
}

func (d Doc) gives(c Change, account, on string) bool {
	for _, g := range d.Grants.All() {
		if d.routineOf(g, c.Agent, account) && SameGrant(g, Grant{Who: c.Agent, As: g.As, On: on, TTL: c.TTL}) {
			return true
		}
	}
	return false
}

// reachesAny also matches an entry of c.On as a grant's on, which keeps a take of a tag that no host carries yet from
// reading held while its grant stays to reach the next host that matches.
func (d Doc) reachesAny(c Change, account string) bool {
	for _, g := range d.Grants.All() {
		if d.routineOf(g, c.Agent, account) && canon.ListHas(c.On, g.On) {
			return true
		}
	}
	for h := range d.Hosts.All() {
		if !d.CoversHost(c.On, h.Name) {
			continue
		}
		for range d.routineGrants(c.Agent, h.Name, h.Value, account) {
			return true
		}
	}
	return false
}
