package approver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	// ErrConfig is a check section of the approver's config that the approver refuses to start with, such as a rule that
	// misses a field, a duration or hour that does not parse or is out of range, an empty window, or a token file that others
	// may write.
	ErrConfig = errors.New("approver: bad configuration")
	ErrNoRule = errors.New("approver: no rule matches the request")
)

// RuleConfig is 1 entry of the config's rules. Every field but Commands is required, because an empty field would read as
// "any" and match more than the owner wrote; an empty Commands allows any command.
type RuleConfig struct {
	Agent    string   `json:"agent"`
	Host     string   `json:"host"` // a host name, "tag:<tag>" or "*", as [policydoc.MatchHost] reads it
	Account  string   `json:"account"`
	MaxTTL   string   `json:"max_ttl"` // a Go duration, from [policydoc.MinTTL] to [policydoc.MaxTTL] seconds
	Commands []string `json:"commands,omitempty"`
}

type rule struct {
	agent, host, account string
	maxTTL               time.Duration
	commands             []string
}

// Rules is the owner's required check: a request passes when at least 1 rule matches all of its fields. The CI token and the
// time window only add to it, so a request that no rule matches is refused whatever else it carries.
type Rules struct{ list []rule }

// NewRules refuses an empty list and any rule with a missing, unparseable or out-of-range field with [ErrConfig].
func NewRules(cfg []RuleConfig) (*Rules, error) {
	if len(cfg) == 0 {
		return nil, fmt.Errorf("%w: rules is empty", ErrConfig)
	}
	out := &Rules{list: make([]rule, 0, len(cfg))}
	for i, c := range cfg {
		ttl, _ := time.ParseDuration(c.MaxTTL) // a text that does not parse gives 0, which the range below refuses
		switch {
		case c.Agent == "" || c.Host == "" || c.Account == "":
			return nil, fmt.Errorf("%w: rules[%d] needs an agent, a host and an account", ErrConfig, i)
		case ttl < policydoc.MinTTL*time.Second || ttl > policydoc.MaxTTL*time.Second:
			return nil, fmt.Errorf("%w: rules[%d].max_ttl is not a duration from %ds to %ds", ErrConfig, i, policydoc.MinTTL, policydoc.MaxTTL)
		case slices.ContainsFunc(c.Commands, func(s string) bool { return !policydoc.ValidCommand(s) }):
			return nil, fmt.Errorf("%w: rules[%d].commands holds a command that no document can name", ErrConfig, i)
		}
		out.list = append(out.list, rule{agent: c.Agent, host: c.Host, account: c.Account, maxTTL: ttl, commands: slices.Clone(c.Commands)})
	}
	return out, nil
}

// Check passes a request that 1 rule matches, with the host's tags taken from the verified policy and not the request. A host
// that the policy does not hold is refused, whatever the rule's host.
func (r *Rules) Check(_ context.Context, q Query) error {
	h, held := q.Doc.Hosts.Get(q.Host)
	for _, x := range r.list {
		if held && x.agent == q.Agent && x.account == q.Account && q.TTL <= x.maxTTL && policydoc.MatchHost(x.host, q.Host, h) &&
			(len(x.commands) == 0 || slices.Contains(x.commands, q.Command)) {
			return nil
		}
	}
	return ErrNoRule
}
