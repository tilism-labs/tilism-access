package delegatecheck_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/delegatecheck/delegatechecktest"
)

const (
	oneRule = `{"account":"deploy","agent":"agent-m","commands":["id"],"host":"s1","max_ttl":"1h"}`
	rules   = `{"rules":[` + oneRule + `]}`
)

func TestDecodeReadsOnlyACanonicalConfigThatItsChecksAccept(t *testing.T) {
	manyRules := func(n int) string {
		return `{"rules":[` + strings.TrimSuffix(strings.Repeat(oneRule+",", n), ",") + `]}`
	}
	manyCommands := func(n int) string {
		return `{"rules":[{"account":"deploy","agent":"agent-m","commands":[` + strings.TrimSuffix(strings.Repeat(`"id",`, n), ",") +
			`],"host":"s1","max_ttl":"1h"}]}`
	}
	for _, row := range []struct {
		name   string
		raw    string
		checks int
	}{
		{"a rule and no window", rules, 1},
		{"a rule and a window", `{"rules":[` + oneRule + `],"window_hours":"08-17"}`, 2},
		{"256 rules", manyRules(256), 1},
		{"64 commands in a rule", manyCommands(64), 1},
		{"257 rules", manyRules(257), 0},
		{"65 commands in a rule", manyCommands(65), 0},
		{"no rules", `{"rules":[]}`, 0},
		{"no rules field", `{"window_hours":"08-17"}`, 0},
		{"a rule with no account", `{"rules":[{"agent":"agent-m","host":"s1","max_ttl":"1h"}]}`, 0},
		{"a window that is not HH-HH", `{"rules":[` + oneRule + `],"window_hours":"8-17"}`, 0},
		{"a field that the type lacks", `{"ci_tokens_file":"/x","rules":[` + oneRule + `]}`, 0},
		{"a space that is not canonical", `{"rules": [` + oneRule + `]}`, 0},
		{"a line end after the object", rules + "\n", 0},
		{"a canonical file 1 byte over the cap", string(delegatechecktest.ConfigOfSize(t, delegatecheck.MaxConfig+1)), 0},
		{"not JSON", "rules", 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			c, err := delegatecheck.Decode([]byte(row.raw))
			if (err == nil) != (row.checks > 0) || (err != nil && !errors.Is(err, delegatecheck.ErrConfig)) {
				t.Fatalf("Decode = %v; want ok = %v and an ErrConfig otherwise", err, row.checks > 0)
			}
			if err != nil {
				if len(c.Rules) != 0 || c.WindowHours != "" {
					t.Errorf("Decode returned %+v with its error, want the zero Config", c)
				}
				return
			}
			if checks, err := delegatecheck.Checks(c); err != nil || len(checks) != row.checks {
				t.Errorf("Checks = %d checks, %v; want %d", len(checks), err, row.checks)
			}
			if b, err := delegatecheck.Encode(c); err != nil || string(b) != row.raw {
				t.Errorf("Encode = %q, %v; want the file's own bytes", b, err)
			}
		})
	}
}

func TestEncodeRefusesAConfigThatDecodeWouldRefuse(t *testing.T) {
	if b, err := delegatecheck.Encode(delegatecheck.Config{}); !errors.Is(err, delegatecheck.ErrConfig) || b != nil {
		t.Errorf("Encode of a config with no rules = %q, %v; want an ErrConfig and no bytes", b, err)
	}
}
