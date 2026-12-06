package cacmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/cahosted"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func hostedConfig(t *testing.T) Config {
	t.Helper()
	root := sshsigtest.ScratchDir(t)
	cfg := Config{
		Hosted: true, CoordinatorURL: "https://127.0.0.1:1", CoordinatorPin: svc.LeafPin([]byte("a certificate")).String(),
		RelayKeyFile: filepath.Join(root, "relay.key"), StateDir: filepath.Join(root, "state"),
		MetricsFile: filepath.Join(root, "tlmaccess-ca.prom"),
	}
	if _, err := cakey.CreateFile(cfg.RelayKeyFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestHostedConfigIsTheVendorsAndNeverACustomers(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(c *Config)
		ok   bool
	}{
		{"the fields of a hosted CA", func(*Config) {}, true},
		{"a tenant", func(c *Config) { c.Tenant = tenant }, false},
		{"a CA key file", func(c *Config) { c.CAKeyFile = "/etc/ca.key" }, false},
		{"a key custody", func(c *Config) { c.KeyCustody = CustodyFile }, false},
		{"a status file", func(c *Config) { c.StatusFile = "/run/ca/status" }, false},
		{"no relay key file", func(c *Config) { c.RelayKeyFile = "" }, false},
		{"a relative state directory", func(c *Config) { c.StateDir = "state" }, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg := Config{Hosted: true, CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: "sha256:00", RelayKeyFile: "/etc/relay.key", StateDir: "/var/lib/ca"}
			row.edit(&cfg)
			if err := cfg.Validate(); (err == nil) != row.ok {
				t.Errorf("Validate = %v, want ok: %v", err, row.ok)
			}
		})
	}
}

func TestInitRefusesAHostedConfig(t *testing.T) {
	if _, err := Init(t.Context(), hostedConfig(t), Seed{}, Options{}); !errors.Is(err, ErrConfig) {
		t.Errorf("Init = %v, want %v", err, ErrConfig)
	}
}

func TestHostedCAStartsServesAndStopsCleanly(t *testing.T) {
	cfg := hostedConfig(t)
	p, err := start(t.Context(), cfg, quiet, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p.sink.every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.serve(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for _, err := os.Stat(cfg.MetricsFile); err != nil && time.Now().Before(deadline); _, err = os.Stat(cfg.MetricsFile) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve = %v; want nil, a clean stop", err)
	}
	raw, err := os.ReadFile(cfg.MetricsFile)
	if err != nil || !strings.Contains(string(raw), metricHostedCurrent+" 0\n") || !strings.Contains(string(raw), metricHostedPending+" 0\n") {
		t.Errorf("the metrics file holds %q, %v; want both key gauges at 0", raw, err)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, tenantsName)); err != nil {
		t.Errorf("the tenant tree is not in the state directory: %v", err)
	}
	lock, err := daemon.TakeLock(filepath.Join(cfg.StateDir, lockName))
	if err != nil {
		t.Fatalf("the lock is held after the stop: %v", err)
	}
	_ = lock.Close()
}

func TestHostedMetricsAreTheCountsInThePrometheusTextFormat(t *testing.T) {
	const want = `# HELP tlmaccess_ca_hosted_bind_jobs_total Bind jobs that the hosted CA answered, by outcome (made a pending key, or refused with REFUSAL_INVALID).
# TYPE tlmaccess_ca_hosted_bind_jobs_total counter
tlmaccess_ca_hosted_bind_jobs_total{outcome="made"} 2
tlmaccess_ca_hosted_bind_jobs_total{outcome="refused"} 1
# HELP tlmaccess_ca_hosted_released_asks_total Ask jobs answered with REFUSAL_RELEASED without a judge, by reason.
# TYPE tlmaccess_ca_hosted_released_asks_total counter
tlmaccess_ca_hosted_released_asks_total{reason="chain_refused"} 1
tlmaccess_ca_hosted_released_asks_total{reason="no_current_key"} 2
# HELP tlmaccess_ca_hosted_pending_tries_total Tries to make a pending key current, by result.
# TYPE tlmaccess_ca_hosted_pending_tries_total counter
tlmaccess_ca_hosted_pending_tries_total{result="failed"} 1
tlmaccess_ca_hosted_pending_tries_total{result="none"} 1
tlmaccess_ca_hosted_pending_tries_total{result="promoted"} 1
# HELP tlmaccess_ca_hosted_pending_evicted_total Pending keys destroyed to make room for a bind job, at the hosted CA's cap of 4096.
# TYPE tlmaccess_ca_hosted_pending_evicted_total counter
tlmaccess_ca_hosted_pending_evicted_total 1
# HELP tlmaccess_ca_hosted_pending_expired_total Pending keys destroyed because no head made them current within their life.
# TYPE tlmaccess_ca_hosted_pending_expired_total counter
tlmaccess_ca_hosted_pending_expired_total 3
# HELP tlmaccess_ca_hosted_current_keys Current keys, over every tenant.
# TYPE tlmaccess_ca_hosted_current_keys gauge
tlmaccess_ca_hosted_current_keys 5
# HELP tlmaccess_ca_hosted_pending_keys Pending keys, over every tenant.
# TYPE tlmaccess_ca_hosted_pending_keys gauge
tlmaccess_ca_hosted_pending_keys 2
`
	m := newMetrics()
	m.enableHosted(func() (int, int) { return 5, 2 })
	m.Bound(false)
	m.Bound(false)
	m.Bound(true)
	m.Released(ca.ReleaseNoKey)
	m.Released(ca.ReleaseNoKey)
	m.Released(ca.ReleaseChain)
	m.Tried(cahosted.TriedPromoted)
	m.Tried(cahosted.TriedNone)
	m.Tried(cahosted.TriedFailed)
	m.Evicted()
	m.Expired(3)
	var out bytes.Buffer
	m.snapshot().hosted.render(&out)
	if got := out.String(); got != want {
		t.Errorf("the hosted metrics are\n%s\nwant\n%s", got, want)
	}
}
