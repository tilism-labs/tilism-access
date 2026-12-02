//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/scratch"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Parts are what the production pipeline is built of besides the state: Run, which runs every program and every file
// change outside tilism's own trees, the Tools, the OS Family, StoreDir, StateDir, TPM, the chip that holds the host's
// delegate key, and Etc, the directory of delegate.json.
type Parts struct {
	Run                *runner.Host
	Tools              *runner.Tools
	Platform           platform.Platform
	Family             rootgroups.Family
	StoreDir, StateDir string
	TPM                tpmkey.Chip
	Etc                string
}

func NewPipeline(p Parts, store *state.Store, v sigdoc.Verifier) (*apply.Pipeline, error) {
	gens, err := generation.New(p.StoreDir)
	if err != nil {
		return nil, err
	}
	prof := p.Platform.Profile()
	pub, err := generation.NewPublisher(gens, p.Run, reloader(p.Run, p.Platform), regfile.FS("/"), prof)
	if err != nil {
		return nil, err
	}
	hostKey, err := sshdHostKey(prof.HostPub)
	if err != nil {
		return nil, err
	}
	host := accountsEnv(p, gens)
	krl := gens.LivePath(render.KRLFile)
	return apply.New(apply.Config{
		StateDir: p.StateDir, Store: store, Generations: gens, Publisher: pub, Runner: p.Run, Platform: p.Platform, Verifier: v,
		Probe: func(ctx context.Context) error {
			return probe(ctx, host, store, accountBound, p.Run, p.StoreDir, krl, prof.SSHDConfig)
		},
		PrivsepDir: func() error { return makePrivsepDir(p.Run, prof.PrivsepDir) },
		Floor:      func(ctx context.Context) error { return requireKRLListing(ctx, p.Run, p.StateDir) },
		HostKey:    hostKey,
		RootReach:  rootreach.Env{Runner: p.Run, Root: "/", Family: p.Family, Sources: p.Platform.RootSources()},
		Processes:  p.Platform.Processes(), Logins: LoginReader(p.Platform, p.Run), Killer: p.Run,
		Clock: time.Now, Boot: p.Platform.Boot, Family: p.Family, Accounts: host,
		TPM: p.TPM, Etc: p.Etc,
		LiveKRL: func(ctx context.Context, keys [][]byte) ([]bool, error) {
			return queryLiveKRL(ctx, gens, p.Run, p.StateDir, keys)
		},
	})
}

// LoginReader is the 1 reader of plat's login log, which the sessions of the pipeline and the login step of a report
// ([Facts.Logins]) both read, so that 1 source decides whether a line proves a login.
func LoginReader(plat platform.Platform, run *runner.Host) report.Reader {
	return report.Reader{Log: plat.LoginLog(), Run: run}
}

// UserDatabase lists the host's user database as the C library resolves it through the name service, which is what
// tilism's accounts and root-reach scans must see.
func UserDatabase(run *runner.Host) func(ctx context.Context) ([]string, bool, error) {
	return nss.Reader{Runner: run, Host: regfile.FS("/")}.Accounts
}

func queryLiveKRL(ctx context.Context, gens *generation.Store, run *runner.Host, stateDir string, keys [][]byte) (_ []bool, err error) {
	dir, err := scratch.Dir(stateDir, "krl-")
	if err != nil {
		return nil, fmt.Errorf("query the live KRL: %w", err)
	}
	defer func() { err = errors.Join(err, scratch.RemoveDir(stateDir, dir)) }()
	return gens.QueryLiveKRL(ctx, run, dir, keys)
}

// liveGenerations is the generation store at a directory as the inbox's checker reads it: the live revoked set, with the
// store opened at each read. A store that cannot be opened is that read's error, which admission takes as a set that covers
// nothing.
type liveGenerations string

func (dir liveGenerations) LiveRevoked() bundle.RevokedSet {
	gens, err := generation.New(string(dir))
	if err != nil {
		return func(yield func(bundle.Thing, error) bool) { yield(bundle.Thing{}, err) }
	}
	return gens.LiveRevoked()
}

// accountsEnv is the host as the account step sees it. KeysDir makes the key file that render writes for an account count
// as apply's own and never as a way in of the account's; without it, every account that apply makes is refused on the
// next run.
func accountsEnv(p Parts, gens *generation.Store) accounts.Env {
	return accounts.Env{Runner: p.Run, Host: regfile.FS("/"), Platform: p.Platform, Tools: p.Tools, KeysDir: gens.LivePath(render.KeysDir)}
}

// requireKRLListing asks the host's ssh-keygen whether it can list a key revocation list. It is asked on every run and
// never remembered, since a package upgrade or downgrade changes the answer between runs.
func requireKRLListing(ctx context.Context, run *runner.Host, stateDir string) (err error) {
	dir, err := scratch.Dir(stateDir, "floor-")
	if err != nil {
		return fmt.Errorf("check the host's OpenSSH: %w", err)
	}
	defer func() { err = errors.Join(err, scratch.RemoveDir(stateDir, dir)) }()
	return generation.RequireKRLListing(ctx, run, dir)
}

// makePrivsepDir makes sshd's privilege separation directory, root's and 0755 less the umask, for a host whose sshd
// starts on the first connection. A directory that exists is left as it is, since sshd judges that one.
func makePrivsepDir(run interface {
	Mkdir(string, os.FileMode) error
}, dir string) error {
	if err := run.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	return nil
}

// accountBound bounds the probe's account step, getent, useradd and chpasswd together. A step that takes longer is stuck,
// and the probe waits on it under the state lock.
const accountBound = 30 * time.Second

// probe is the login probe of the live generation, and makes the probe account ahead of sshd's first look at it. A
// failure to make the account, or a step that runs past accountBound, is ErrInconclusive and never a refusal that would
// revert or withdraw.
func probe(ctx context.Context, host accounts.Env, store *state.Store, accountBound time.Duration, run loginprobe.Runner, storeDir, krl, sshdConfig string) error {
	accountCtx, cancel := context.WithTimeout(ctx, accountBound)
	err := ensureProbeAccount(accountCtx, host, store)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: the probe account: %w", loginprobe.ErrInconclusive, err)
	}
	return loginprobe.Probe(ctx, run, storeDir, krl, sshdConfig)
}

// ensureProbeAccount makes the probe account when the host lacks it, and records it as tilism's before the step that makes
// it runs, which is what lets a later run adopt it.
func ensureProbeAccount(ctx context.Context, host accounts.Env, store *state.Store) error {
	l, err := store.Ledger(ctx)
	if err != nil {
		return err
	}
	return host.EnsureProbeAccount(ctx, l.Record(), l.Before)
}

// reloader is none while only sshd's socket listens, since the next connection reads the new configuration, and
// platform.ErrSshdDown when nothing serves sshd.
func reloader(run *runner.Host, plat platform.Platform) func(context.Context) error {
	return func(ctx context.Context) error {
		r, err := plat.ReloadSshd()
		if err != nil {
			return err
		}
		exec := func(a platform.Argv) error { return run.Run(runner.Cmd{Ctx: ctx, Name: a.Name, Args: a.Args}) }
		needed, err := r.Needed(func(a platform.Argv) bool { return exec(a) == nil })
		if err != nil || !needed {
			return err
		}
		return exec(r.Argv)
	}
}
