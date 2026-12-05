// Package ownerchange is the owner device's half of an owner change, a policy change that a Console session asked for. It
// holds a listed change to this device's verified head, builds the edit of policy.yaml that makes the head hold it, and
// keeps in [Record] how each change it saw waiting ended, and it signs and sends nothing.
package ownerchange

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const IDPrefix = "o-"

// life is how long an owner change waits: the coordinator reads one as expired once its ts is more than 15 minutes behind its
// clock.
const life = 900 * time.Second

// latest is the last second that the document's time form (RFC 3339, UTC) can spell, 9999-12-31T23:59:59Z. The wire holds
// a ts to 2^53-1 seconds, which is far past it.
var latest = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

// ParseID reads an owner change's ID as the owner types it, `o-` and 32 lower-case hex digits, and returns it whole, because
// the service names the change by the whole ID.
func ParseID(arg string) (string, error) {
	if digits, ok := strings.CutPrefix(arg, IDPrefix); ok && names.ValidHex16(digits) {
		return arg, nil
	}
	return "", fmt.Errorf("an owner change's ID is o- and 32 lower-case hex digits, and %q is not one", arg)
}

type action struct {
	policy policydoc.ChangeAction
	name   string
}

// actions maps an action of the wire to the policy's and the document's name. An action that it lacks is one that this build
// does not know, and [Parse] refuses it.
var actions = map[ownerv1.OwnerChangeAction]action{
	ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE: {policydoc.ActionAgentRemove, "agent_remove"},
	ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE:  {policydoc.ActionAccessGive, "access_give"},
	ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE:  {policydoc.ActionAccessTake, "access_take"},
	ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_CA_SERVER:    {policydoc.ActionCAServer, "ca_server"},
}

// Change is an owner change as the service listed it, after [Parse]. Every field is the service's word until it is held to a
// verified head: [Build] and [Change.HeldBy] are the only readers that decide anything from it.
type Change struct {
	ID         string
	Action     policydoc.ChangeAction
	Name       string
	Agent      string
	As         string
	On         []string
	TTL        uint64
	CAHost     policydoc.CAHost
	SessionKey string
	AskedAt    time.Time
	State      ownerv1.RequestState
	wire       *ownerv1.OwnerChange
}

// ErrMalformed is an owner change that the wire's check passed and that this device still can't show or judge: an unspellable
// ts or an action that this build has no mapping for.
var ErrMalformed = errors.New("the owner change can't be read")

// Parse refuses with [ErrMalformed] what the wire's check leaves: an action that [actions] lacks, and a ts whose ask or
// expiry is past [latest].
func Parse(c *ownerv1.OwnerChange) (Change, error) {
	if err := c.Validate(); err != nil {
		return Change{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// This is reached only by an action that the proto gained before [actions] did, which this build must not guess the
	// meaning of.
	a, ok := actions[c.GetAction()]
	if !ok {
		return Change{}, fmt.Errorf("%w: its action %d is one that this build does not know", ErrMalformed, c.GetAction())
	}
	// The bound is checked in seconds, before a time is made of the ts, so that the conversion to int64 below can't wrap.
	if c.GetTs() > uint64(latest.Add(-life).Unix()) { //nolint:gosec // G115: a constant time after 1970
		return Change{}, fmt.Errorf("%w: its ts %d is past the last time that the document can spell", ErrMalformed, c.GetTs())
	}
	out := Change{
		ID: c.GetId(), Action: a.policy, Name: a.name, Agent: c.GetAgent(), As: c.GetAs(), On: c.GetOn(),
		TTL: uint64(c.GetTtlS()), SessionKey: c.GetSessionKey(), State: c.GetState(),
		AskedAt: time.Unix(int64(c.GetTs()), 0).UTC(), //nolint:gosec // G115: bounded by latest just above
		wire:    proto.CloneOf(c),
	}
	if h := c.GetCaHost(); h != nil {
		out.CAHost = policydoc.CAHost{Name: h.GetName(), RelayKey: h.GetRelayKey()}
	}
	return out, nil
}

func (c Change) ExpiresAt() time.Time { return c.AskedAt.Add(life) }

// CheckAsked returns [ErrMalformed] when c's ask is more than its life ahead of now, which no honest service lists, so
// that such a change is never kept or approved and every kept change expires by this device's clock.
func (c Change) CheckAsked(now time.Time) error {
	if c.AskedAt.After(now.Add(life)) {
		return fmt.Errorf("%w: it was asked at %s, further ahead of this device's clock than an owner change waits", ErrMalformed, c.AskedAt.Format(time.RFC3339))
	}
	return nil
}

func (c Change) policyChange() policydoc.Change {
	return policydoc.Change{Action: c.Action, Agent: c.Agent, As: c.As, On: policydoc.NewList(c.On...), TTL: c.TTL, CAHost: c.CAHost}
}

// content is the distinct change that c asks for: its action, agent, account, server and relay key. It leaves out the ID, the
// ask, the session, the targets and the TTL, because 1 head that approves an action approves every copy that differs only in
// them.
func (c Change) content() string {
	relay := c.CAHost.RelayKey
	if k, err := names.KeyLine(relay); err == nil {
		relay = string(k.Marshal())
	}
	return fmt.Sprintf("%d %q %q %q %q", c.Action, c.Agent, c.As, c.CAHost.Name, relay)
}

func (c Change) HeldBy(head policydoc.Doc) bool { return policydoc.Holds(head, c.policyChange()) }
