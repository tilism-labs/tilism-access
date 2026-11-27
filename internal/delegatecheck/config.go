package delegatecheck

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const MaxConfig = 64 << 10

const (
	// maxRules and MaxCommands are the max of Config.Rules's and RuleConfig.Commands's tags, since a tag takes no constant.
	// [NewRules] enforces both, and the tags bound what the canonical decoder holds.
	maxRules      = 256
	MaxCommands   = 64
	valuesPerRule = 1 + 4 + 1 + MaxCommands
)

// limits are canon's caps for a config: a command is written in at most twice its 200 bytes when each byte needs an
// escape. MaxHeld is 16 times the file, which the densest file of [MaxConfig] bytes stays under.
var limits = canon.Limits{MaxBytes: MaxConfig, MaxDepth: 4, MaxKey: 16, MaxString: 2 * policydoc.MaxCommand, MaxEntries: maxRules,
	MaxValues: 3 + maxRules*valuesPerRule, MaxHeld: 16 * MaxConfig}

// Config is the owner's local checks as a file: the rules, and the time window when there is one. The host reads it from
// /etc/tilism-access/delegate.json as canonical JSON, and the approver reads the same 2 sections from its own config as
// JSON.
type Config struct {
	Rules       []RuleConfig `bundle:"rules,max=256"`
	WindowHours string       `bundle:"window_hours,omitempty"`
}

// Decode reads a config file's bytes and refuses, with [ErrConfig], what is not canonical JSON of a [Config], holds a
// field that the type lacks, is over [MaxConfig] bytes or the caps of its tags, or holds a rule or a window that
// [NewRules] or [NewTimeWindow] refuses.
func Decode(raw []byte) (Config, error) {
	var c Config
	if _, err := canon.Decode(raw, limits, &c); err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if _, err := Checks(c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Encode refuses what Decode would refuse, so that a file is never written that its reader then refuses.
func Encode(c Config) ([]byte, error) {
	b, err := canon.Encode(&c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Checks makes the checks that c names, in the order that [RunChecks] runs them: the rules, and then the time window when
// there is one.
func Checks(c Config) ([]Check, error) {
	rules, err := NewRules(c.Rules)
	if err != nil {
		return nil, err
	}
	checks := []Check{rules}
	if c.WindowHours != "" {
		w, err := NewTimeWindow(c.WindowHours)
		if err != nil {
			return nil, err
		}
		checks = append(checks, w)
	}
	return checks, nil
}
