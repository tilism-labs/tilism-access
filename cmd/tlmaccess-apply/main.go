// Command tlmaccess-apply applies owner-signed SSH access to this server, as root and with no network.
package main

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/cmd"
	"github.com/tilism-labs/tilism-access/internal/host/netdenial"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/scratch"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/version"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// memoryLimit is the GOMEMLIMIT of apply's unit, kept well under its MemoryMax. A run that cron starts has no such
// variable, so main sets it.
const memoryLimit = 80 << 20

func main() {
	if _, set := os.LookupEnv("GOMEMLIMIT"); !set {
		debug.SetMemoryLimit(memoryLimit)
	}
	os.Exit(cmd.Main(context.Background(), os.Args[1:], env()))
}

func isSelf(path string) (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	a, err := os.Stat(exe)
	if err != nil {
		return false, err
	}
	b, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return os.SameFile(a, b), nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// env is what the verbs read of this process and host. It is a function so that a test reads the release key that the
// shipped binary embeds.
func env() cmd.Env {
	run := runner.New()
	paths := cmd.Paths{Etc: "/etc/tilism-access", Base: spoolBase}
	chip := tpmkey.Hardware{}
	return cmd.Env{
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Root:     os.Geteuid() == 0,
		SudoUser: os.Getenv("SUDO_USER"),
		Paths:    paths,
		Layout:   layout,
		Run:      run,
		TPM:      chip,
		CA: cmd.RunnerCA{Run: run, StatusFile: packaging.CAStatusFile, KeyFiles: cmd.CAKeyFiles(spoolBase),
			Systemd: func() (bool, error) { return systemdRuns(run) }},
		Verifier: func(ctx context.Context) (sigdoc.Verifier, func(), error) { return verifier(ctx, run, paths.State()) },
		Facts:    func() (cmd.Facts, error) { return facts(run, paths) },
		Systemd:  func() (bool, error) { return systemdRuns(run) },
		Cgroup:   cgroup,
		IsSelf:   isSelf,
		Exists:   exists,
		Probe:    netdenial.Probe,
		Pipeline: func(_ context.Context, st *state.Store, v sigdoc.Verifier) (cmd.Pipeline, error) {
			tools := runner.NewTools(run)
			sel, err := selectPlatform(tools)
			if err != nil {
				return nil, err
			}
			return cmd.NewPipeline(cmd.Parts{Run: run, Tools: tools, Platform: sel.Platform, Family: family, StoreDir: paths.Etc, StateDir: paths.State(),
				TPM: chip, Etc: paths.Etc}, st, v)
		},
		Clock:      time.Now,
		ReleaseKey: packaging.ReleasePub(),
		Build:      version.BuildID(),
		Version:    version.String(),
		Pull:       cmd.DefaultPullTimes,
		Join:       cmd.NewJoinEnv(),
		Units:      packaging.Units(),
		UnitDir:    unitDir,
		Exit:       os.Exit,
	}
}

func layout() (spool.Layout, error) {
	u, err := user.Lookup(syncUser)
	if err != nil {
		return spool.Layout{}, fmt.Errorf("the sync account %s is not there, so the package is not installed whole: %w", syncUser, err)
	}
	uid, uerr := strconv.Atoi(u.Uid)
	gid, gerr := strconv.Atoi(u.Gid)
	if uerr != nil || gerr != nil {
		return spool.Layout{}, fmt.Errorf("the sync account %s has no numeric uid and gid", syncUser)
	}
	return spool.Layout{RootUID: 0, SyncUID: uid, SyncGID: gid}, nil
}

// verifier is the dual verifier over the ssh-keygen that runner resolves; done removes its scratch directory under
// state/.
func verifier(ctx context.Context, run *runner.Host, stateDir string) (sigdoc.Verifier, func(), error) {
	keygen, err := run.Path("ssh-keygen")
	if err != nil {
		return nil, nil, err
	}
	dir, err := scratch.Dir(stateDir, "verify-")
	if err != nil {
		return nil, nil, err
	}
	done := func() { _ = scratch.RemoveDir(stateDir, dir) }
	v, err := sshsig.NewOpenSSHVerifier(ctx, keygen, dir)
	if err != nil {
		done()
		return nil, nil, err
	}
	return v, done, nil
}

// selectPlatform selects the platform from root-owned facts only, with no pin, as enrolment does.
func selectPlatform(tools *runner.Tools) (*platform.Selection, error) {
	return platform.Select(regfile.FS("/"), osDefinition(tools), nil, rootowned.ReadProblem)
}

func facts(run *runner.Host, paths cmd.Paths) (cmd.Facts, error) {
	tools := runner.NewTools(run)
	sel, err := selectPlatform(tools)
	if err != nil {
		return cmd.Facts{}, err
	}
	p := sel.Platform
	judge, err := cmd.NewEnrolJudge(cmd.Parts{Run: run, Tools: tools, Platform: p, Family: family, StoreDir: paths.Etc, StateDir: paths.State()})
	if err != nil {
		return cmd.Facts{}, err
	}
	return cmd.Facts{HostPub: p.Profile().HostPub, Systemd: p.Init() == platform.InitSystemd, Logins: cmd.LoginReader(p, run), Users: cmd.UserDatabase(run), Enrol: judge}, nil
}
