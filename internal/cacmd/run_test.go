package cacmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/tpmkey/tpmtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestStartRefusesWhatTheFilesAndTheWiringCannotBelieve(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(t *testing.T, s *setup)
		want error
	}{
		{"a state directory that the group may write", func(t *testing.T, s *setup) { chmod(t, s.cfg.StateDir, 0o770) }, cakey.ErrKeyFile},
		{"a CA key file that the group may read", func(t *testing.T, s *setup) { chmod(t, s.cfg.CAKeyFile, 0o640) }, cakey.ErrKeyFile},
		{"a relay key file that the group may read", func(t *testing.T, s *setup) { chmod(t, s.cfg.RelayKeyFile, 0o640) }, cakey.ErrKeyFile},
		{"a relay key that is the CA key", func(t *testing.T, s *setup) { s.cfg.RelayKeyFile = s.cfg.CAKeyFile }, ErrConfig},
		{"a TPM custody on a machine with no chip", func(t *testing.T, s *setup) { s.cfg.KeyCustody = CustodyTPM }, ErrConfig},
		{"a state directory that another CA holds", func(t *testing.T, s *setup) {
			lock, err := daemon.TakeLock(filepath.Join(s.cfg.StateDir, lockName))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = lock.Close() })
		}, daemon.ErrLocked},
		{"a state directory with no anchor", func(t *testing.T, s *setup) {
			if err := os.Remove(filepath.Join(s.cfg.StateDir, headName)); err != nil {
				t.Fatal(err)
			}
		}, policydoc.ErrInvalid},
		{"a spend directory that the group may write", func(t *testing.T, s *setup) {
			dir := filepath.Join(s.cfg.StateDir, spendsName)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			chmod(t, dir, 0o770)
		}, cakey.ErrKeyFile},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := newSetup(t)
			s.anchor(t)
			row.edit(t, s)
			p, err := start(t.Context(), s.cfg, quiet, Options{})
			if !errors.Is(err, row.want) {
				t.Errorf("start = %v; want %v", err, row.want)
			}
			if err == nil {
				_ = p.close()
			}
		})
	}
}

func TestAStartThatFailsAfterTheLockReleasesIt(t *testing.T) {
	s := newSetup(t)
	if _, err := start(t.Context(), s.cfg, quiet, Options{}); !errors.Is(err, policydoc.ErrInvalid) {
		t.Fatalf("start = %v; want %v", err, policydoc.ErrInvalid)
	}
	lock, err := daemon.TakeLock(filepath.Join(s.cfg.StateDir, lockName))
	if err != nil {
		t.Fatalf("the lock is still held after the refused start: %v", err)
	}
	_ = lock.Close()
}

func TestAStartThatAnotherCAsLockRefusesWritesNothingToTheStateDirectory(t *testing.T) {
	s := newSetup(t)
	s.anchor(t)
	lock, err := daemon.TakeLock(filepath.Join(s.cfg.StateDir, lockName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if _, err := start(t.Context(), s.cfg, quiet, Options{}); !errors.Is(err, daemon.ErrLocked) {
		t.Fatalf("start = %v; want %v", err, daemon.ErrLocked)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.StateDir, scratchName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused start left the scratch directory: stat = %v", err)
	}
}

func TestRunWritesTheMetricsFileWhileRunningAndStopsCleanlyWhenItsContextEnds(t *testing.T) {
	s := newSetup(t)
	s.anchor(t)
	s.cfg.MetricsFile = filepath.Join(s.root, "tlmaccess-ca.prom")
	p, err := start(t.Context(), s.cfg, quiet, Options{})
	if err != nil {
		t.Fatal(err)
	}
	p.sink.every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.serve(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for _, err := os.Stat(s.cfg.MetricsFile); err != nil && time.Now().Before(deadline); _, err = os.Stat(s.cfg.MetricsFile) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve = %v; want nil, a clean stop", err)
	}
	if raw, err := os.ReadFile(s.cfg.MetricsFile); err != nil || !strings.Contains(string(raw), "# TYPE "+metricLeaseHeld+" counter\n") {
		t.Errorf("the metrics file holds %q, %v; want the text of the metrics", raw, err)
	}
	lock, err := daemon.TakeLock(filepath.Join(s.cfg.StateDir, lockName))
	if err != nil {
		t.Fatalf("the lock is held after the stop: %v", err)
	}
	_ = lock.Close()
}

func TestRunWhoseContextHasEndedIsACleanStopWhateverItsStartRefused(t *testing.T) {
	s := newSetup(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Run(ctx, s.cfg, quiet, Options{}); err != nil {
		t.Errorf("Run after a stop = %v; want nil, a clean stop", err)
	}
}

func TestServeWritesTheMetricsFileAtTheStopWithTheReportsOfTheRelay(t *testing.T) {
	m := newMetrics()
	path := filepath.Join(t.TempDir(), "tlmaccess-ca.prom")
	p := &process{relay: reportsThenStops{m}, metrics: m, sink: sinkAt(m, path, quiet), log: quiet}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.serve(ctx); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), "tlmaccess_ca_judge_outcomes_total{outcome=\"issued\"} 1\n") { //nolint:gosec // G304: a file in the test's own temporary directory
		t.Errorf("the metrics file holds %q, %v; want the report of the relay", raw, err)
	}
}

func TestServeKeepsRunningWhenTheMetricsFileCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := newMetrics()
	p := &process{relay: stoppedBy{nil}, metrics: m, sink: sinkAt(m, filepath.Join(blocker, "m.prom"), quiet), log: quiet}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.serve(ctx); err != nil {
		t.Errorf("serve = %v; want nil, because an unwritable metrics file is no reason to stop", err)
	}
}

func TestStartLoadsTheKeyFromTheTPMWhenTheCustodyIsTPM(t *testing.T) {
	s := newSetup(t)
	s.anchor(t)
	chip := tpmtest.New()
	s.cfg.KeyCustody, s.cfg.CAKeyFile = CustodyTPM, filepath.Join(s.root, "ca.blob")
	key, err := cakey.CreateTPM(t.Context(), chip, s.cfg.CAKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Close(); err != nil {
		t.Fatal(err)
	}
	p, err := start(t.Context(), s.cfg, quiet, Options{Chip: chip})
	if err != nil {
		t.Fatalf("start = %v", err)
	}
	if err := p.close(); err != nil {
		t.Error(err)
	}
}

type stoppedBy struct{ err error }

func (r stoppedBy) Run(ctx context.Context) error { <-ctx.Done(); return r.err }

type failsWith struct{ err error }

func (r failsWith) Run(context.Context) error { return r.err }

type reportsThenStops struct{ m *metrics }

func (r reportsThenStops) Run(ctx context.Context) error {
	r.m.Judged(ca.Issued)
	<-ctx.Done()
	return nil
}

func TestServeEndsWithTheErrorThatStoppedIt(t *testing.T) {
	for _, row := range []struct {
		name   string
		relay  runner
		cancel bool
		want   error
	}{
		{"a relay that refuses its chain", failsWith{policydoc.ErrChain}, false, policydoc.ErrChain},
		{"a context that ends", stoppedBy{nil}, true, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			closed := false
			p := &process{relay: row.relay, metrics: newMetrics(), log: quiet, closers: []func() error{func() error { closed = true; return nil }}}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if row.cancel {
				cancel()
			}
			err := p.serve(ctx)
			if !errors.Is(err, row.want) || !closed || (!row.cancel && ctx.Err() != nil) {
				t.Errorf("serve = %v with the closers run: %v and the context ended: %v; want %v, true and %v", err, closed, ctx.Err() != nil, row.want, row.cancel)
			}
		})
	}
}
