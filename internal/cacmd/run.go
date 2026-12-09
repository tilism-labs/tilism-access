// Package cacmd wires the routine CA behind tlmaccess-ca into 1 process: it reads the config, takes the state directory,
// loads the keys, builds the parts of package ca, and runs the relay with its metrics.
package cacmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	lockName    = "lock"
	headName    = "head.json"
	scratchName = "scratch"
	spendsName  = "spends"
)

type Options struct {
	// Chip is the TPM for [CustodyTPM]; a config that asks for a TPM is refused when it is nil.
	Chip tpmkey.Chip
	// Now is the clock, [time.Now] when nil. The relay needs the monotonic reading that [time.Now] keeps.
	Now func() time.Time
}

type runner interface {
	Run(ctx context.Context) error
}

type process struct {
	relay   runner
	metrics *metrics
	sink    *fileSink
	closers []func() error
	log     *slog.Logger
}

// Run starts the CA that cfg describes and serves until ctx ends, which is a clean stop (nil). It returns the start's
// refusal, which is [ErrNoFirstHead] for a seed that no served head passes yet, or the error that stopped the relay, which
// is [policydoc.ErrChain] for a follower that refuses its chain. A config with Hosted set runs the hosted CA
// ([cahosted.Host]) instead, which ends only with its context or with the failure of its bind relay.
func Run(ctx context.Context, cfg Config, log *slog.Logger, opts Options) error {
	p, err := start(ctx, cfg, log, opts)
	switch {
	case err != nil && ctx.Err() != nil:
		// A stop while the start fetches its first head is a clean stop, not exit 8, so the unit doesn't read as failed.
		return nil //nolint:nilerr // Run's contract: an ended context is a clean stop, whatever the start was doing

	case err != nil:
		return err
	}
	return p.serve(ctx)
}

// start makes the CA from cfg and refuses with the first of its faults, among them a state directory that another CA
// holds ([daemon.ErrLocked]) and a seed whose first head is not served or fails ([ErrNoFirstHead]). The lock is taken
// before anything is written to the state directory, so that a CA refused for another's lock leaves the directory as it
// was. Whatever a later refusal found open is closed.
func start(ctx context.Context, cfg Config, log *slog.Logger, opts Options) (*process, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	p := &process{log: log, metrics: newMetrics()}
	if cfg.MetricsFile != "" {
		p.sink = &fileSink{m: p.metrics, path: cfg.MetricsFile, every: metricsEvery, log: log}
	}
	var relay runner
	var err error
	if cfg.Hosted {
		relay, err = p.buildHosted(ctx, cfg, opts, os.Geteuid())
	} else {
		relay, err = p.build(ctx, cfg, opts, os.Geteuid())
	}
	if err != nil {
		return nil, errors.Join(err, p.close())
	}
	p.relay = relay
	return p, nil
}

// build opens what the relay is made of, in the order of [start]'s refusals, and makes the relay. What it opens is added to
// p.closers as it goes.
func (p *process) build(ctx context.Context, cfg Config, opts Options, uid int) (*ca.Relay, error) {
	if err := checkDir(cfg.StateDir, uid); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	caKey, err := p.loadCAKey(ctx, cfg, opts.Chip, uid)
	if err != nil {
		return nil, err
	}
	relayKey, err := cakey.LoadFile(cfg.RelayKeyFile, uid, names.RelayKey)
	if err != nil {
		return nil, fmt.Errorf("relay_key_file: %w", err)
	}
	if err := checkDistinct(caKey, relayKey); err != nil {
		return nil, err
	}
	service, err := svc.New(cfg.CoordinatorURL, cfg.CoordinatorPin, cfg.CoordinatorRoot, "")
	if err != nil {
		return nil, fmt.Errorf("%w: coordinator: %w", ErrConfig, err)
	}
	remote, err := ca.DialRemote(service, cfg.Tenant, relayKey, opts.Now)
	if err != nil {
		return nil, fmt.Errorf("%w: coordinator: %w", ErrConfig, err)
	}
	remote.WithObserver(p.metrics)
	lock, err := daemon.TakeLock(filepath.Join(cfg.StateDir, lockName))
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	p.closers = append(p.closers, lock.Close)
	// The verifier makes its scratch directory, which is a write to the state directory, so it comes after the lock. The
	// verifier refuses a scratch directory whose ancestors another user owns or can write, so that no swap of a
	// directory reaches it.
	verifier, err := daemon.OpenVerifier(ctx, filepath.Join(cfg.StateDir, scratchName))
	if err != nil {
		return nil, err
	}
	store := statusStore{Store: followerstore.New(filepath.Join(cfg.StateDir, headName)), path: cfg.StatusFile, log: p.log}
	if err := anchorIfSeeded(ctx, store.Store, cfg.StateDir, verifier, remote.FetchHead, caKey.PublicKey(), relayKey.PublicKey(), opts.Now()); err != nil {
		return nil, fmt.Errorf("the anchor: %w", err)
	}
	follower, err := policydoc.NewFollower(ctx, verifier, remote.Fetch, store)
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	if err := store.writeHeld(ctx); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	spends, err := openSpends(ctx, cfg.StateDir, uid, opts.Now(), p.log)
	if err != nil {
		return nil, err
	}
	return ca.NewRelay(ca.RelayConfig{
		Remote: remote, Chain: follower, Now: opts.Now, Log: p.log, Observer: p.metrics,
		Judge: ca.Config{
			Tenant: cfg.Tenant, Key: caKey, Verifier: verifier, Spends: spends,
			Revocations: ca.NewRecords(remote, verifier, p.log).WithObserver(p.metrics),
		},
	})
}

// checkDir refuses a directory that [cakey.OpenDir] does not accept for the user uid: it must be owned by that user or
// root, and not writable by the group or others.
func checkDir(dir string, uid int) error {
	d, err := cakey.OpenDir(dir, uid)
	if err != nil {
		return err
	}
	return d.Close()
}

func (p *process) loadCAKey(ctx context.Context, cfg Config, chip tpmkey.Chip, uid int) (ca.Signer, error) {
	k, closeKey, err := openCAKey(ctx, cfg.KeyCustody, cfg.CAKeyFile, chip, uid, false)
	if err != nil {
		return nil, err
	}
	if closeKey != nil {
		p.closers = append(p.closers, closeKey)
	}
	return k, nil
}

// openCAKey opens the CA key at path as custody keeps it. When create is set it makes the key first if its file is not
// there, and a file that is there under the other custody is still a refusal, so that no key is ever swapped for one of
// the other kind.
func openCAKey(ctx context.Context, custody, path string, chip tpmkey.Chip, uid int, create bool) (ca.Signer, func() error, error) {
	switch custody {
	case CustodyFile:
		k, err := cakey.LoadFile(path, uid, names.FileCAKey)
		if create && errors.Is(err, fs.ErrNotExist) {
			k, err = cakey.CreateFile(path)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("ca_key_file: %w", err)
		}
		return k, nil, nil
	case CustodyTPM:
		if chip == nil {
			return nil, nil, fmt.Errorf("%w: key_custody is %q, and this CA has no TPM", ErrConfig, custody)
		}
		k, err := cakey.LoadTPM(ctx, chip, path, uid)
		if create && errors.Is(err, fs.ErrNotExist) {
			k, err = cakey.CreateTPM(ctx, chip, path)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("ca_key_file: %w", err)
		}
		return k, k.Close, nil
	}
	return nil, nil, fmt.Errorf("%w: key_custody %q", ErrConfig, custody)
}

// checkDistinct refuses a relay key that is the CA key, because a thief of the relay key could then sign certificates.
func checkDistinct(caKey, relayKey ca.Signer) error {
	if bytes.Equal(relayKey.PublicKey().Marshal(), caKey.PublicKey().Marshal()) {
		return fmt.Errorf("%w: the relay key is the CA key, and a thief of the relay key could then sign certificates", ErrConfig)
	}
	return nil
}

// openSpends opens the spend store in the state directory. The directory is judged by [checkDir] before [ca.OpenSpends]
// reads it, because the spends in it decide which asks the CA signs again.
func openSpends(ctx context.Context, stateDir string, uid int, now time.Time, log *slog.Logger) (*ca.SpendDir, error) {
	dir := filepath.Join(stateDir, spendsName)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("spends: %w", err)
	}
	if err := checkDir(dir, uid); err != nil {
		return nil, fmt.Errorf("spends: %w", err)
	}
	s, err := ca.OpenSpends(ctx, dir, now, log)
	if err != nil {
		return nil, fmt.Errorf("spends: %w", err)
	}
	return s, nil
}

// serve runs the relay, and the metrics writer when there is one, until ctx ends or the relay fails, then writes the file
// a last time, after the relay's last report, and releases what start opened.
func (p *process) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	if p.sink != nil {
		wg.Go(func() { p.sink.run(ctx) })
	}
	p.log.Info("the CA serves", slog.Bool("metrics_file", p.sink != nil))
	err := p.relay.Run(ctx)
	cancel()
	wg.Wait()
	if p.sink != nil {
		p.sink.write()
	}
	return errors.Join(err, p.close())
}

// close releases what start opened, in the reverse of the order that it opened it.
func (p *process) close() error {
	var errs []error
	for i := len(p.closers) - 1; i >= 0; i-- {
		errs = append(errs, p.closers[i]())
	}
	p.closers = nil
	return errors.Join(errs...)
}
