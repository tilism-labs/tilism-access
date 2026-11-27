package delegatecheck

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	// ErrConfig is a check section of a config that its reader refuses to start with, such as a rule that misses a field or
	// a window that is empty. The approver wraps its own refusals in it as well.
	ErrConfig = errors.New("delegatecheck: bad configuration")
	ErrNoRule = errors.New("delegatecheck: no rule matches the request")
)

// RuleConfig is 1 entry of the config's rules, read as JSON by the approver and as a canonical file by the host. Every
// field but Commands is required, because an empty field would read as "any" and match more than the owner wrote, and an
// empty Commands allows any command.
type RuleConfig struct {
	Agent    string   `json:"agent" bundle:"agent"`
	Host     string   `json:"host" bundle:"host"`
	Account  string   `json:"account" bundle:"account"`
	MaxTTL   string   `json:"max_ttl" bundle:"max_ttl"`
	Commands []string `json:"commands,omitempty" bundle:"commands,omitempty,max=64"`
}

type rule struct {
	agent, host, account string
	maxTTL               time.Duration
	commands             []string
}

// Rules is the owner's required check: a request passes when at least 1 rule matches all of its fields. The CI token and the
// time window only add to it, so a request that no rule matches is refused whatever else it carries.
type Rules struct{ list []rule }

// NewRules refuses an empty list, a list of more than 256 rules, and any rule with a missing, unparseable or
// out-of-range field or with more than 64 commands, with [ErrConfig].
func NewRules(cfg []RuleConfig) (*Rules, error) {
	switch {
	case len(cfg) == 0:
		return nil, fmt.Errorf("%w: rules is empty", ErrConfig)
	case len(cfg) > maxRules:
		return nil, fmt.Errorf("%w: rules holds more than %d rules", ErrConfig, maxRules)
	}
	out := &Rules{list: make([]rule, 0, len(cfg))}
	for i, c := range cfg {
		ttl, _ := time.ParseDuration(c.MaxTTL) // a text that does not parse gives 0, which the range below refuses
		switch {
		case c.Agent == "" || c.Host == "" || c.Account == "":
			return nil, fmt.Errorf("%w: rules[%d] needs an agent, a host and an account", ErrConfig, i)
		case ttl < policydoc.MinTTL*time.Second || ttl > policydoc.MaxTTL*time.Second:
			return nil, fmt.Errorf("%w: rules[%d].max_ttl is not a duration from %ds to %ds", ErrConfig, i, policydoc.MinTTL, policydoc.MaxTTL)
		case len(c.Commands) > MaxCommands:
			return nil, fmt.Errorf("%w: rules[%d].commands holds more than %d commands", ErrConfig, i, MaxCommands)
		case slices.ContainsFunc(c.Commands, func(s string) bool { return !policydoc.ValidCommand(s) }):
			return nil, fmt.Errorf("%w: rules[%d].commands holds a command that no document can name", ErrConfig, i)
		}
		out.list = append(out.list, rule{agent: c.Agent, host: c.Host, account: c.Account, maxTTL: ttl, commands: slices.Clone(c.Commands)})
	}
	return out, nil
}

// Check passes a request that 1 rule matches. The host is resolved in the verified policy that the query carries, so a tag is
// the policy's and not the request's, and a host that the policy does not hold is refused.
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
