package approve

import (
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// Every text of shownChange that the service chose is quoted by [policy.Verbatim], once, here: agent, as, server and each
// entry of on.
type shownChange struct {
	Kind       string   `json:"kind"`
	ID         string   `json:"id"`
	Action     string   `json:"action"`
	Agent      *string  `json:"agent"`
	As         *string  `json:"as"`
	On         []string `json:"on"`
	TTL        *uint64  `json:"ttl_s"`
	Server     *string  `json:"server"`
	AskedAt    string   `json:"asked_at"`
	ExpiresAt  string   `json:"expires_at"`
	SessionKey string   `json:"session_key"`
	Held       bool     `json:"held"`
}

// ownerChangeRow is the entry of the owner change at position n, and false for one that is not shown. A change that
// [ownerchange.Parse] refuses is left out with 1 `tilism:` line on Admin.Err, and one not pending or past its end by this device's
// clock is left out with none. held is asked of head, the head that this device verified, and never of the service.
func (a Approver) ownerChangeRow(head policydoc.Doc, n int, listed *ownerv1.OwnerChange) (shownChange, bool) {
	c, err := ownerchange.Parse(listed)
	if err != nil {
		say(a.Admin.Err, "tilism: the owner change at position %d of the listing is not shown: %v\n", n, err)
		return shownChange{}, false
	}
	if c.State != ownerv1.RequestState_REQUEST_STATE_PENDING || a.Admin.Now().After(c.ExpiresAt()) {
		return shownChange{}, false
	}
	q := func(s string) *string {
		quoted := policy.Verbatim(s)
		return &quoted
	}
	shown := shownChange{
		Kind: kindOwnerChange, ID: c.ID, Action: c.Name, On: []string{}, AskedAt: jsondoc.Time(c.AskedAt),
		ExpiresAt: jsondoc.Time(c.ExpiresAt()), SessionKey: c.SessionKey, Held: c.HeldBy(head),
	}
	switch c.Action {
	case policydoc.ActionAgentRemove:
		shown.Agent = q(c.Agent)
	case policydoc.ActionAccessGive, policydoc.ActionAccessTake:
		shown.Agent, shown.As = q(c.Agent), q(c.As)
		for _, on := range c.On {
			shown.On = append(shown.On, policy.Verbatim(on))
		}
		if c.TTL != 0 {
			shown.TTL = &c.TTL
		}
	case policydoc.ActionCAServer:
		shown.Server = q(c.CAHost.Name)
	}
	return shown, true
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
