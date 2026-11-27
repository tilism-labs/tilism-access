package delegatecheck

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var matching = RuleConfig{Agent: "agent-m", Host: "s1", Account: "deploy", MaxTTL: "1h"}

// An empty field would read as any, so it is a refusal to start.
func TestNewRulesRefusesAConfigThatWouldMatchMoreThanTheOwnerWrote(t *testing.T) {
	with := func(edit func(*RuleConfig)) []RuleConfig {
		c := matching
		edit(&c)
		return []RuleConfig{c}
	}
	for _, row := range []struct {
		name string
		cfg  []RuleConfig
		ok   bool
	}{
		{name: "a complete rule with no commands", cfg: []RuleConfig{matching}, ok: true},
		{name: "no rules", cfg: nil},
		{name: "an empty list of rules", cfg: []RuleConfig{}},
		{name: "a rule with no agent", cfg: with(func(c *RuleConfig) { c.Agent = "" })},
		{name: "a rule with no host", cfg: with(func(c *RuleConfig) { c.Host = "" })},
		{name: "a rule with no account", cfg: with(func(c *RuleConfig) { c.Account = "" })},
		{name: "a rule with no max_ttl", cfg: with(func(c *RuleConfig) { c.MaxTTL = "" })},
		{name: "a max_ttl that is not a duration", cfg: with(func(c *RuleConfig) { c.MaxTTL = "1h30x" })},
		{name: "a max_ttl under the shortest certificate", cfg: with(func(c *RuleConfig) { c.MaxTTL = "59s" })},
		{name: "a max_ttl over the longest certificate", cfg: with(func(c *RuleConfig) { c.MaxTTL = "24h1s" })},
		{name: "a command that no document can name", cfg: with(func(c *RuleConfig) { c.Commands = []string{"id", ""} })},
		{name: "257 rules", cfg: slices.Repeat([]RuleConfig{matching}, maxRules+1)},
		{name: "a rule of 65 commands", cfg: with(func(c *RuleConfig) { c.Commands = slices.Repeat([]string{"id"}, maxCommands+1) })},
		{name: "a bad rule after a good one", cfg: []RuleConfig{matching, {Agent: "agent-m"}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := NewRules(row.cfg); (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Errorf("NewRules = %v; want ok = %v and an ErrConfig otherwise", err, row.ok)
			}
		})
	}
}

func TestNewTimeWindowReadsOnlyHHDashHH(t *testing.T) {
	for _, row := range []struct {
		text string
		ok   bool
	}{
		{text: "08-17", ok: true},
		{text: "22-06", ok: true},
		{text: "09-24", ok: true},
		{text: "09-17x"},
		{text: "09-1+"},
		{text: "+9-17"},
		{text: "05--1"},
		{text: "09-09"},
		{text: "24-06"},
		{text: "06-25"},
	} {
		t.Run(row.text, func(t *testing.T) {
			if _, err := NewTimeWindow(row.text); (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Errorf("NewTimeWindow(%q) = %v; want ok = %v and an ErrConfig otherwise", row.text, err, row.ok)
			}
		})
	}
}

// The rules are asked directly, because the scope refuses such a host before a check runs in a pass. A rule for every host
// must not cover a host that has no entry, whose tags are unknown.
func TestRulesRefuseAHostThatThePolicyDoesNotHold(t *testing.T) {
	rules, err := NewRules([]RuleConfig{{Agent: "agent-m", Host: "*", Account: "deploy", MaxTTL: "1h"}})
	if err != nil {
		t.Fatal(err)
	}
	q := Query{Agent: "agent-m", Host: "s9", Account: "deploy", TTL: time.Minute, Doc: policydoc.Doc{}}
	if err := rules.Check(t.Context(), q); !errors.Is(err, ErrNoRule) {
		t.Errorf("Check = %v; want ErrNoRule", err)
	}
}

func TestTimeWindowPassesFromInclusiveToExclusiveInUTCAndAcrossMidnight(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2027, 1, 15, h, m, s, 0, time.UTC) }
	for _, row := range []struct {
		window string
		now    time.Time
		pass   bool
	}{
		{"08-17", at(7, 59, 59), false},
		{"08-17", at(8, 0, 0), true},
		{"08-17", at(16, 59, 59), true},
		{"08-17", at(17, 0, 0), false},
		{"22-06", at(21, 59, 59), false},
		{"22-06", at(22, 0, 0), true},
		{"22-06", at(23, 59, 59), true},
		{"22-06", at(0, 0, 0), true},
		{"22-06", at(5, 59, 59), true},
		{"22-06", at(6, 0, 0), false},
		{"09-24", at(23, 59, 59), true},
		// 07:00 in UTC+10 is 21:00 of the day before in UTC, which is outside 06-08 although the local hour is inside it.
		{"06-08", time.Date(2027, 1, 15, 7, 0, 0, 0, time.FixedZone("UTC+10", 10*3600)), false},
	} {
		t.Run(fmt.Sprintf("%s at %s", row.window, row.now.Format(time.RFC3339)), func(t *testing.T) {
			w, err := NewTimeWindow(row.window)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Check(t.Context(), Query{Now: row.now}); (err == nil) != row.pass || (err != nil && !errors.Is(err, ErrTimeWindow)) {
				t.Errorf("Check = %v; want pass = %v", err, row.pass)
			}
		})
	}
}
