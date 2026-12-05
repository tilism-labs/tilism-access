package ownerchange

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// Stop is a reason that `tilism approve o-…` publishes nothing for a change. Its text is a sentence to the owner and holds
// no field of the change, which is the service's word.
type Stop struct {
	ID        string
	text      string
	CoveredBy string
}

func (s *Stop) Error() string { return s.text }

func (s *Stop) Is(target error) bool {
	t, ok := target.(*Stop)
	return ok && t.ID == s.ID
}

var (
	StopNoAgent  = &Stop{ID: "no-agent", text: "that agent isn't in your policy any more, so nothing changed"}
	StopNoRole   = &Stop{ID: "no-role", text: "that account isn't in your policy, so nothing changed"}
	StopNoHost   = &Stop{ID: "no-host", text: "a server that this change names isn't in your policy, so nothing changed"}
	StopExpired  = &Stop{ID: "expired", text: "this request from the Console expired, so nothing changed. Ask again from the Console"}
	StopNotFound = &Stop{ID: "not-found", text: "this request isn't waiting any more, so nothing changed. It may have been answered on another device"}
	// StopStillCovered is an access_take that would change nothing, because another routine grant of the agent for the
	// role's account still covers a server that the change covers.
	StopStillCovered = &Stop{ID: "still-covered", text: "another grant still gives that access, so nothing changed"}
	// StopCAHost is a ca_server: `tilism ca host` signs the CA key and the relay key that its own install reads on the server,
	// and the change carries no CA key and a relay key that is only the service's word.
	StopCAHost = &Stop{ID: "ca-host", text: "a server becomes your CA only through tilism ca host SERVER in Terminal, so nothing changed"}
)

// ErrAlready is a change that the verified head already holds, which `approve` ends at `already` with nothing signed or sent.
var ErrAlready = errors.New("your policy already has this change, so nothing was signed")

// Edit is what makes the head hold a change, and exactly 1 of its fields is set. Apply is an edit of policy.yaml, and Revoke
// is the agent that an agent_remove takes out by `tilism agent revoke`'s own path, so that its agent record is posted before
// policy.yaml changes.
type Edit struct {
	Apply  func(old []byte) ([]byte, error)
	Revoke string
}

// Build is the [Edit] that makes head hold c. It decides in order, and the first match ends it: [ErrMalformed] for a change
// asked further ahead of now than its life, [ErrAlready] when head holds c, [StopExpired] or [StopNotFound], an access_give's
// [StopNoAgent], [StopNoRole] or [StopNoHost], then the edit. So a rerun after a publish ends at [ErrAlready] whatever the
// service says.
func Build(head policydoc.Doc, c Change, now time.Time) (Edit, error) {
	if err := c.CheckAsked(now); err != nil {
		return Edit{}, err
	}
	if c.HeldBy(head) {
		return Edit{}, ErrAlready
	}
	switch {
	case c.State == ownerv1.RequestState_REQUEST_STATE_EXPIRED || now.After(c.ExpiresAt()):
		return Edit{}, StopExpired
	case c.State != ownerv1.RequestState_REQUEST_STATE_PENDING:
		return Edit{}, StopNotFound
	}
	if c.Action == policydoc.ActionAccessGive {
		if err := checkGive(head, c); err != nil {
			return Edit{}, err
		}
	}
	return edit(head, c)
}

// checkGive refuses an access_give whose agent, role or server head lacks, by [policydoc.Lacks], the rule that the
// coordinator refuses its posting by too.
func checkGive(head policydoc.Doc, c Change) error {
	switch lack, _ := policydoc.Lacks(head, c.policyChange()); lack {
	case policydoc.LacksAgent:
		return StopNoAgent
	case policydoc.LacksRole:
		return StopNoRole
	case policydoc.LacksHost:
		return StopNoHost
	case policydoc.LacksNothing:
	}
	return nil
}

// edit is the edit that makes head hold c, for a change that [checkGive] passed. Each action reuses what the command of the
// same job does.
func edit(head policydoc.Doc, c Change) (Edit, error) {
	switch c.Action {
	case policydoc.ActionAgentRemove:
		return Edit{Revoke: c.Agent}, nil
	case policydoc.ActionAccessGive:
		on := gives(head, c)
		return Edit{Apply: func(old []byte) ([]byte, error) { return policy.AddRoutineGrants(old, c.Agent, c.As, on, c.TTL) }}, nil
	case policydoc.ActionAccessTake:
		take, err := takes(head, c)
		if err != nil {
			return Edit{}, err
		}
		// policy.yaml is the head's source while nothing is staged, which the publish holds before it writes this edit, so
		// the file's grants are the head's.
		return Edit{Apply: func(old []byte) ([]byte, error) { return policy.RemoveGrants(old, take) }}, nil
	case policydoc.ActionCAServer:
		return Edit{}, StopCAHost
	}
	return Edit{}, fmt.Errorf("%w: it has no action", ErrMalformed)
}

func gives(head policydoc.Doc, c Change) []string {
	var out []string
	for _, on := range c.On {
		one := c
		one.On = []string{on}
		if !one.HeldBy(head) {
			out = append(out, on)
		}
	}
	return out
}

// takes is which grants an access_take removes: each routine grant of the agent whose role has the account of c.As and whose
// on is an entry of c.On. When another such grant still covers a server that the change covers, it is [StopStillCovered] and
// nothing is built.
func takes(head policydoc.Doc, c Change) (func(policydoc.Grant) bool, error) {
	reaches := func(g policydoc.Grant) bool {
		only := head
		only.Grants = policydoc.NewList(g)
		return !c.HeldBy(only)
	}
	take := func(g policydoc.Grant) bool { return slices.Contains(c.On, g.On) && reaches(g) }
	after := head
	after.Grants = canon.FilterList(head.Grants, func(g policydoc.Grant) bool { return !take(g) })
	if c.HeldBy(after) {
		return take, nil
	}
	for _, g := range after.Grants.All() {
		if reaches(g) {
			text := fmt.Sprintf("%s: the grant of %s as %s on %s stays", StopStillCovered.text, policy.Verbatim(g.Who), policy.Verbatim(g.As), policy.Verbatim(g.On))
			return nil, &Stop{ID: StopStillCovered.ID, text: text, CoveredBy: g.On}
		}
	}
	return nil, StopStillCovered
}
