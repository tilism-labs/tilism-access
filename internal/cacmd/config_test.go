package cacmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func TestLoadConfigRefusesWhatTheCACannotStartFrom(t *testing.T) {
	s := newSetup(t)
	s.cfg.MetricsFile = "/var/lib/node_exporter/tlmaccess-ca.prom"
	raw, err := json.Marshal(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	good := string(raw)
	for _, row := range []struct {
		name string
		text string
		mode os.FileMode
		want error
	}{
		{"a good file", good, 0o600, nil},
		{"a file that the group may read", good, 0o640, cakey.ErrKeyFile},
		{"a field that this version does not know", strings.Replace(good, "{", `{"extra":1,`, 1), 0o600, ErrConfig},
		{"a key twice", strings.Replace(good, `"tenant"`, `"tenant":"x","tenant"`, 1), 0o600, ErrConfig},
		{"a missing tenant", strings.Replace(good, `"tenant":"`+tenant+`"`, `"tenant":""`, 1), 0o600, ErrConfig},
		{"a tenant that is no lower-case UUID", strings.Replace(good, tenant, strings.ToUpper(tenant), 1), 0o600, ErrConfig},
		{"a relative key path", strings.Replace(good, s.cfg.CAKeyFile, "ca.key", 1), 0o600, ErrConfig},
		{"a custody that no one keeps", strings.Replace(good, `"file"`, `"exec"`, 1), 0o600, ErrConfig},
		{"a relative metrics file", strings.Replace(good, s.cfg.MetricsFile, "metrics.prom", 1), 0o600, ErrConfig},
	} {
		t.Run(row.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(row.text), row.mode); err != nil {
				t.Fatal(err)
			}
			chmod(t, path, row.mode)
			got, err := LoadConfig(path, os.Geteuid())
			if !errors.Is(err, row.want) || (row.want == nil && got != s.cfg) {
				t.Errorf("LoadConfig = %+v, %v; want %v and the config that was written", got, err, row.want)
			}
		})
	}
}

func TestLoadConfigDeletesNothingBesideTheConfig(t *testing.T) {
	s := newSetup(t)
	raw, err := json.Marshal(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.root, "config.json")
	staged := filepath.Join(s.root, keys.TempKeyName("config.json"))
	for _, p := range []string{path, staged} {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		chmod(t, p, 0o600)
	}
	if _, err := LoadConfig(path, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staged); err != nil {
		t.Errorf("reading the config removed the file beside it: %v", err)
	}
}
