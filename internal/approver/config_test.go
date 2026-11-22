package approver

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func goodConfig() map[string]any {
	return map[string]any{
		"coordinator_url": "https://coordinator.example.test", "coordinator_pin": "sha256:" + strings.Repeat("a", 64),
		"tenant": tenant, "key_file": "/etc/tlmaccess/delegate.key", "state_dir": "/var/lib/tlmaccess/approver",
		"rules": []any{map[string]any{"agent": "agent-m", "host": "s1", "account": "deploy", "max_ttl": "1h"}},
	}
}

func loadText(t *testing.T, text string) (Config, error) {
	t.Helper()
	return loadTextAt(t, text, 0o600)
}

func loadTextAt(t *testing.T, text string, mode os.FileMode) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "approver.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

func withEdit(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	c := goodConfig()
	edit(c)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLoadConfigRefusesAFileThatIsNotExactlyOneKnownObject(t *testing.T) {
	good := withEdit(t, func(map[string]any) {})
	rows := []struct {
		name string
		text string
	}{
		{"text that is not JSON", "tenant: x"},
		{"an empty file", ""},
		{"an unknown field", withEdit(t, func(c map[string]any) { c["anchor"] = map[string]any{} })},
		{"data after the object", good + "\n{}"},
		{"a key twice", strings.Replace(good, `"tenant"`, `"tenant":"x","tenant"`, 1)},
		{"a key twice under another case", strings.Replace(good, `"tenant"`, `"Tenant":"x","tenant"`, 1)},
		{"a key twice in a rule", strings.Replace(good, `"agent"`, `"agent":"x","agent"`, 1)},
		{"a file over its cap", good + strings.Repeat(" ", maxConfig)},
		{"a relative key_file", withEdit(t, func(c map[string]any) { c["key_file"] = "delegate.key" })},
		{"a relative state_dir", withEdit(t, func(c map[string]any) { c["state_dir"] = "state" })},
		{"a relative ci_tokens_file", withEdit(t, func(c map[string]any) { c["ci_tokens_file"] = "tokens" })},
		{"an interval under 1 s", withEdit(t, func(c map[string]any) { c["poll_interval"] = "999ms" })},
		{"an interval over 5 min", withEdit(t, func(c map[string]any) { c["poll_interval"] = "301s" })},
		{"an interval that is not a duration", withEdit(t, func(c map[string]any) { c["poll_interval"] = "soon" })},
	}
	for _, name := range []string{"coordinator_url", "coordinator_pin", "tenant", "key_file", "state_dir"} {
		rows = append(rows, struct{ name, text string }{"a missing " + name, withEdit(t, func(c map[string]any) { delete(c, name) })})
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			if _, err := loadText(t, row.text); !errors.Is(err, ErrConfig) {
				t.Errorf("LoadConfig = %v; want ErrConfig", err)
			}
		})
	}
	for _, mode := range []os.FileMode{0o620, 0o602} {
		t.Run(fmt.Sprintf("a good file at mode %04o", mode), func(t *testing.T) {
			if _, err := loadTextAt(t, good, mode); !errors.Is(err, ErrConfig) || !errors.Is(err, ErrUntrusted) {
				t.Errorf("LoadConfig = %v; want ErrConfig and ErrUntrusted", err)
			}
		})
	}
}

func TestLoadConfigReadsTheFieldsAndDefaultsTheInterval(t *testing.T) {
	for _, row := range []struct {
		interval string
		want     time.Duration
	}{{"", 5 * time.Second}, {"1s", time.Second}, {"5m", 5 * time.Minute}} {
		c, err := loadText(t, withEdit(t, func(c map[string]any) {
			if row.interval != "" {
				c["poll_interval"] = row.interval
			}
		}))
		if err != nil {
			t.Fatalf("interval %q: %v", row.interval, err)
		}
		if got, err := c.poll(); err != nil || got != row.want {
			t.Errorf("interval %q: poll = %v, %v; want %v", row.interval, got, err, row.want)
		}
		if c.Tenant != tenant || c.KeyFile != "/etc/tlmaccess/delegate.key" || len(c.Rules) != 1 || c.Rules[0].MaxTTL != "1h" {
			t.Errorf("the config's fields were not read: %+v", c)
		}
	}
}
