package cahost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Target is the machine that the install acts on. Its zero value is the machine that the process runs on.
type Target struct {
	Layout Layout
	Exec   Exec
}

func (t Target) machine() (Layout, Exec) {
	l, ex := t.Layout, t.Exec
	if l == (Layout{}) {
		l = DefaultLayout()
	}
	if ex == nil {
		ex = OSExec{}
	}
	return l, ex
}

// Spec is what the owner's tool hands the install, as the JSON object that tlmaccess-ca --install reads from stdin.
type Spec struct {
	CoordinatorURL  string `json:"coordinator_url"`
	CoordinatorPin  string `json:"coordinator_pin"`
	CoordinatorRoot string `json:"coordinator_root,omitempty"`
	// Tenant is the coordinator's tenant ID, a lower-case UUID. It is what the owner's device holds, never the policy's name
	// for the tenant, because every ask is judged against it.
	Tenant  string           `json:"tenant"`
	Custody string           `json:"custody"`
	Anchor  policydoc.Anchor `json:"anchor"`
	Target  `json:"-"`
}

// Result is the public half of the CA's 2 keys, as key lines. The CA key is the policy's routine_ca, and the relay key is the
// one in ca_host.relay_key.
type Result = cacmd.Keys

// maxSpec bounds the Spec that [ReadSpec] reads: at most 16 admin keys of 1 KiB each, with the room that JSON adds.
const maxSpec = 64 << 10

// ReadSpec reads the 1 JSON object of a [Spec] from r, and refuses an unknown field, a key twice, and anything after the
// object. It judges nothing else: [Install] holds the Spec to its checks.
func ReadSpec(r io.Reader) (Spec, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxSpec+1))
	if err != nil {
		return Spec{}, fmt.Errorf("cahost: spec: %w", err)
	}
	if len(raw) > maxSpec {
		return Spec{}, fmt.Errorf("cahost: spec: over %d bytes", maxSpec)
	}
	var s Spec
	if err := daemon.DecodeConfig(raw, &s); err != nil {
		return Spec{}, fmt.Errorf("cahost: spec: %w", err)
	}
	return s, nil
}

// The refusals that the owner's tool tells apart, each matched with [errors.Is].
var (
	ErrPlatform = errors.New("cahost: this machine is not Linux with systemd and an installed tlmaccess-ca")
	ErrNoTPM    = errors.New("cahost: TPM custody needs the " + tssGroup + " group and the TPM's device, and this machine lacks one")
	// ErrKeyLost is a machine whose config is in place and one of whose keys is gone. A new key is never made then, because it
	// would change the CA that the owner's policy names.
	ErrKeyLost = errors.New("cahost: the config is in place and a key that it names is gone, so run `tilism ca uninstall SERVER` and then `tilism ca host SERVER` to make a new CA")
)

// ExitKeyLost is the exit code of tlmaccess-ca for a lost key: --install gives it for [ErrKeyLost], and --init gives it for a
// TPM key file that its chip refuses to load ([tpmkey.ErrLoad]). The install reads it from --init as [ErrKeyLost].
const ExitKeyLost = 6

// ExitNotInstalled is the exit code of tlmaccess-ca --installed for a machine that is no CA, so that a caller tells it from the
// 1 of an error. [ErrNoTPM]'s code is 3 as well, but --installed gives every error 1, so the 2 meanings of 3 never reach one
// caller.
const ExitNotInstalled = 3

// Install makes this machine the owner's routine CA, as root, and returns the public lines of the CA key and the relay key
// only when every step has passed. The config goes into place only once the keys exist, so a config with a key gone is
// [ErrKeyLost] and never a half install. A rerun converges and never makes a key twice.
func Install(ctx context.Context, s Spec) (Result, error) {
	l, ex := s.machine()
	cfg := s.config(l)
	acct, exists, err := preflight(l, cfg, s.Anchor)
	if err != nil {
		return Result{}, err
	}
	if acct, err = ensureAccount(ctx, ex, l, s.Custody, acct, exists); err != nil {
		return Result{}, err
	}
	ca := owner{acct.UID, acct.GID}
	if err := ensureDir(l.StateDir, 0o700, ca); err != nil {
		return Result{}, err
	}
	if err := stageConfig(l, cfg, ca); err != nil {
		return Result{}, err
	}
	keys, err := initKeys(ctx, ex, l, acct, s.Anchor)
	if err != nil {
		return Result{}, err
	}
	if err := commitFile(l.ConfigFile()); err != nil {
		return Result{}, err
	}
	if err := startUnit(ctx, ex, l, s.Custody); err != nil {
		return Result{}, err
	}
	return keys, nil
}

// config is the CA's config file for the layout. The key files sit in the state directory, which only the CA user may
// reach.
func (s Spec) config(l Layout) cacmd.Config {
	return cacmd.Config{
		CoordinatorURL: s.CoordinatorURL, CoordinatorPin: s.CoordinatorPin, CoordinatorRoot: s.CoordinatorRoot, Tenant: s.Tenant,
		KeyCustody: s.Custody, CAKeyFile: l.CAKeyFile(), RelayKeyFile: l.RelayKeyFile(), StateDir: l.StateDir,
	}
}

// preflight makes every refusal that needs no write, and returns the CA's account when it already exists.
func preflight(l Layout, cfg cacmd.Config, anchor policydoc.Anchor) (acct Account, exists bool, err error) {
	if err := cfg.Validate(); err != nil {
		return Account{}, false, fmt.Errorf("cahost: %w", err)
	}
	if err := policydoc.CheckAnchor(anchor); err != nil {
		return Account{}, false, fmt.Errorf("cahost: %w", err)
	}
	if err := checkLayout(l); err != nil {
		return Account{}, false, err
	}
	if err := checkPlatform(l); err != nil {
		return Account{}, false, err
	}
	if cfg.KeyCustody == cacmd.CustodyTPM {
		if err := checkTPM(l); err != nil {
			return Account{}, false, err
		}
	}
	if err := checkKeysKept(l); err != nil {
		return Account{}, false, err
	}
	return judgedAccount(l)
}

func checkPlatform(l Layout) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("%w: this is %s", ErrPlatform, runtime.GOOS)
	}
	for _, d := range []string{l.UnitDir, l.SystemdRun} {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return fmt.Errorf("%w: there is no directory %s", ErrPlatform, d)
		}
	}
	if fi, err := os.Stat(l.Binary); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: there is no file %s", ErrPlatform, l.Binary)
	}
	return nil
}

func checkTPM(l Layout) error {
	if _, err := l.GroupID(tssGroup); err != nil {
		return fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	if _, err := os.Stat(l.TPMDevice); err != nil {
		return fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	return nil
}

func checkKeysKept(l Layout) error {
	if _, err := os.Lstat(l.ConfigFile()); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	for _, p := range []string{l.CAKeyFile(), l.RelayKeyFile()} {
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrKeyLost, p)
		} else if err != nil {
			return fmt.Errorf("cahost: %w", err)
		}
	}
	return nil
}

func judgedAccount(l Layout) (acct Account, exists bool, err error) {
	acct, err = l.Lookup(User)
	switch {
	case errors.Is(err, calayout.ErrNoAccount):
		return Account{}, false, nil
	case err != nil:
		return Account{}, false, err
	}
	return acct, true, judge(l, acct)
}

// ensureAccount makes the CA user when it is not there, and under TPM custody puts it in the tss group. It returns the
// account as the files now show it, judged again, since the tools' own defaults decide the uid.
func ensureAccount(ctx context.Context, ex Exec, l Layout, custody string, acct Account, exists bool) (Account, error) {
	if !exists {
		_, err := ex.Run(ctx, Command{Program: "useradd", Args: []string{
			"--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
			"--comment", "tilism access routine CA (no login)", User,
		}})
		if err != nil {
			return Account{}, err
		}
		if acct, exists, err = judgedAccount(l); err != nil || !exists {
			return Account{}, errors.Join(err, fmt.Errorf("cahost: useradd ran, and %s is still not an account", User))
		}
	}
	if custody == cacmd.CustodyTPM {
		tss, err := l.GroupID(tssGroup)
		if err != nil {
			return Account{}, err
		}
		if !slices.Contains(acct.Groups, tss) {
			if _, err := ex.Run(ctx, Command{Program: "usermod", Args: []string{"--append", "--groups", tssGroup, User}}); err != nil {
				return Account{}, err
			}
			if acct, _, err = judgedAccount(l); err != nil {
				return Account{}, err
			}
		}
	}
	return acct, nil
}

func stageConfig(l Layout, cfg cacmd.Config, ca owner) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	if err := ensureDir(l.ConfigDir, 0o755, installer()); err != nil {
		return err
	}
	return stageFile(l.ConfigFile(), 0o600, ca, bytes.NewReader(append(raw, '\n')), maxText)
}

func initKeys(ctx context.Context, ex Exec, l Layout, acct Account, anchor policydoc.Anchor) (Result, error) {
	stdin, err := json.Marshal(anchor)
	if err != nil {
		return Result{}, fmt.Errorf("cahost: %w", err)
	}
	out, err := ex.Run(ctx, Command{Program: l.Binary, Args: []string{"--init", "--config", tempName(l.ConfigFile())}, Stdin: stdin, As: &acct})
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == ExitKeyLost {
		err = fmt.Errorf("%w: %w", ErrKeyLost, err)
	}
	if err != nil {
		return Result{}, err
	}
	keys, err := cacmd.ParseKeys(out)
	if err != nil {
		return Result{}, fmt.Errorf("cahost: %w", err)
	}
	return keys, nil
}

// startUnit writes the unit, makes systemd read it, enables it and restarts the CA, so that a running one reads the
// config and the anchor again.
func startUnit(ctx context.Context, ex Exec, l Layout, custody string) error {
	text, err := unitText(l, custody)
	if err != nil {
		return err
	}
	if err := replaceFile(l.UnitFile(), 0o644, installer(), bytes.NewReader(text), maxText); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", calayout.UnitName}, {"restart", calayout.UnitName}} {
		if _, err := ex.Run(ctx, Command{Program: "systemctl", Args: args}); err != nil {
			return fmt.Errorf("systemctl %s: %w", args[0], err)
		}
	}
	return nil
}

// Installed is [calayout.Installed] of the target's layout, which is the 1 answer to whether this machine is a CA. A machine
// that a failed [Install] or [Uninstall] left half done counts.
func Installed(t Target) (bool, error) {
	l, _ := t.machine()
	return calayout.Installed(l)
}
