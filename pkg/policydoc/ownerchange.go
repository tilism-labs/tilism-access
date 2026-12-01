package policydoc

import (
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
		if d.routineOf(g, c.Agent, account) && g.Command == "" && g.TTL == c.TTL && g.On == on {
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
