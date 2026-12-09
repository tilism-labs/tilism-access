package cacmd

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/cahosted"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const tenantsName = "tenants"

// buildHosted opens what the hosted CA is made of in the order of [process.build]'s refusals, and makes no key of its own,
// since each tenant's keys are made by its bind jobs. What it opens is added to p.closers as it goes.
func (p *process) buildHosted(ctx context.Context, cfg Config, opts Options, uid int) (*cahosted.Host, error) {
	if err := checkDir(cfg.StateDir, uid); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	relayKey, err := cakey.LoadFile(cfg.RelayKeyFile, uid, names.RelayKey)
	if err != nil {
		return nil, fmt.Errorf("relay_key_file: %w", err)
	}
	service, err := svc.New(cfg.CoordinatorURL, cfg.CoordinatorPin, cfg.CoordinatorRoot, "")
	if err != nil {
		return nil, fmt.Errorf("%w: coordinator: %w", ErrConfig, err)
	}
	lock, err := daemon.TakeLock(filepath.Join(cfg.StateDir, lockName))
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	p.closers = append(p.closers, lock.Close)
	verifier, err := daemon.OpenVerifier(ctx, filepath.Join(cfg.StateDir, scratchName))
	if err != nil {
		return nil, err
	}
	store, err := cahosted.Open(filepath.Join(cfg.StateDir, tenantsName), uid, p.log, p.metrics)
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	p.metrics.enableHosted(store.Counts)
	return &cahosted.Host{Store: store, Service: service, Relay: relayKey, Verifier: verifier, Now: opts.Now, Log: p.log, Obs: p.metrics}, nil
}
