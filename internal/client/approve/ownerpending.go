package approve

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// changeFields are the fields that both entries of an owner change carry. Every text that the service chose is quoted by
// [policy.Verbatim], once, in [fieldsOf]: agent, as, server and each entry of on.
type changeFields struct {
	ID     string   `json:"id"`
	Action string   `json:"action"`
	Agent  *string  `json:"agent"`
	As     *string  `json:"as"`
	On     []string `json:"on"`
	TTL    *uint64  `json:"ttl_s"`
	Server *string  `json:"server"`
}

type shownChange struct {
	Kind string `json:"kind"`
	changeFields
	AskedAt    string `json:"asked_at"`
	ExpiresAt  string `json:"expires_at"`
	SessionKey string `json:"session_key"`
	Held       bool   `json:"held"`
}

// shownAnswer is an owner change that ended, as `pending --json` prints it in `answered`. by is null for an expiry, and
// device and session_key are null where the end names none.
type shownAnswer struct {
	changeFields
	End        string  `json:"end"`
	By         *string `json:"by"`
	Device     *string `json:"device"`
	EndedAt    string  `json:"ended_at"`
	SessionKey *string `json:"session_key"`
}

const (
	byDevice  = "device"
	byConsole = "console"
)

// ownerChange is the owner change at position n of the page, and false for one that is not shown. A change that [ownerchange.Parse]
// refuses, or whose ask is further ahead of this device's clock than its life, is left out with 1 `tilism:` line on Admin.Err. A
// change that is not pending, or is past its end by this device's clock, is left out with none, because a device acts only on a
// pending change.
func (a Approver) ownerChange(n int, listed *ownerv1.OwnerChange) (ownerchange.Change, bool) {
	c, err := ownerchange.Parse(listed)
	if err == nil {
		err = c.CheckAsked(a.Admin.Now())
	}
	if err != nil {
		say(a.Admin.Err, "tilism: the owner change at position %d of the listing is not shown: %v\n", n, err)
		return ownerchange.Change{}, false
	}
	if c.State != ownerv1.RequestState_REQUEST_STATE_PENDING || a.Admin.Now().After(c.ExpiresAt()) {
		return ownerchange.Change{}, false
	}
	return c, true
}

// shownOf is the entry of c in `waiting`, with held asked of the head that this device verified, and never of the service.
func shownOf(c ownerchange.Change, head policydoc.Doc) shownChange {
	return shownChange{
		Kind: kindOwnerChange, changeFields: fieldsOf(c), AskedAt: jsondoc.Time(c.AskedAt),
		ExpiresAt: jsondoc.Time(c.ExpiresAt()), SessionKey: c.SessionKey, Held: c.HeldBy(head),
	}
}

func answerOf(e ownerchange.Answered) shownAnswer {
	end := e.Ended
	shown := shownAnswer{changeFields: fieldsOf(e.Change), End: end.End, EndedAt: jsondoc.Time(end.At)}
	switch {
	case end.Console:
		shown.By = pointer(byConsole)
		if end.SessionKey != "" {
			shown.SessionKey = pointer(end.SessionKey)
		}
	case end.End != ownerchange.EndExpired:
		shown.By = pointer(byDevice)
		if end.Device != "" {
			shown.Device = pointer(policy.Verbatim(end.Device))
		}
	}
	return shown
}

func fieldsOf(c ownerchange.Change) changeFields {
	f := changeFields{ID: c.ID, Action: c.Name, On: []string{}}
	switch c.Action {
	case policydoc.ActionAgentRemove:
		f.Agent = pointer(policy.Verbatim(c.Agent))
	case policydoc.ActionAccessGive, policydoc.ActionAccessTake:
		f.Agent, f.As = pointer(policy.Verbatim(c.Agent)), pointer(policy.Verbatim(c.As))
		for _, on := range c.On {
			f.On = append(f.On, policy.Verbatim(on))
		}
		if c.TTL != 0 {
			f.TTL = pointer(c.TTL)
		}
	case policydoc.ActionCAServer:
		f.Server = pointer(policy.Verbatim(c.CAHost.Name))
	}
	return f
}

func pointer[T any](v T) *T { return &v }

// decide is the end of each of due that has one, by its ID, from 1 page of the activity log and from head, the head that this
// device verified. A log that can't be read gives no end and 1 `tilism:` line on Admin.Err, so that the listing still prints
// and a later read decides the changes.
func (a Approver) decide(ctx context.Context, sess session, tenant string, head policydoc.Parsed, now time.Time, due []ownerchange.Seen) map[string]ownerchange.Ended {
	resp, err := coordinator.ListActivity(ctx, sess.service, tenant, sess.read, ownerchange.ActivityKinds()...)
	if err != nil {
		say(a.Admin.Err, "tilism: the owner changes that left the listing are decided by a later read, because the activity log could not be read: %v\n", err)
		return nil
	}
	h := ownerchange.HeadOf(resp.GetEvents(), head)
	ends := map[string]ownerchange.Ended{}
	for _, s := range due {
		if e, ok := ownerchange.Answer(s, resp.GetEvents(), h, now); ok {
			ends[s.Change.ID] = e
		}
	}
	return ends
}

func (s shownChange) text() string {
	var what string
	switch {
	case s.Server != nil:
		what = "make " + *s.Server + " the CA"
	case s.As == nil:
		what = "remove the agent " + *s.Agent
	default:
		verb := "give"
		if s.Action == "access_take" {
			verb = "take from"
		}
		what = fmt.Sprintf("%s the agent %s the account %s on %s", verb, *s.Agent, *s.As, strings.Join(s.On, ", "))
		if s.TTL != nil {
			what += fmt.Sprintf(" for %d seconds", *s.TTL)
		}
	}
	line := fmt.Sprintf("  %s  a Console session (%s) asks to %s, asked at %s and waiting until %s\n", s.ID, s.SessionKey, what, s.AskedAt, s.ExpiresAt)
	if s.Held {
		line += "    held     your policy already has this change\n"
	}
	return line
}
