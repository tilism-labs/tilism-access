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

// Target is the machine that the CA's root modes act on. Its zero value is the machine that the process runs on.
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

// Spec is what apply hands a start, as the JSON object that tlmaccess-ca --start reads from stdin.
type Spec struct {
	CoordinatorURL  string `json:"coordinator_url"`
	CoordinatorPin  string `json:"coordinator_pin"`
	CoordinatorRoot string `json:"coordinator_root,omitempty"`
	// Tenant is the coordinator's tenant ID, a lower-case UUID. It is what the server enrolled under, never the policy's name
	// for the tenant, because every ask is judged against it.
	Tenant  string `json:"tenant"`
	Custody string `json:"custody"`
	// CA and Relay are the public key lines of the pair that the server reported, which the start's keys must be.
	CA    string `json:"ca_pub,omitempty"`
	Relay string `json:"ca_relay_pub,omitempty"`
	// Anchor holds the admin keys and the threshold of the applied grants document, at version 0 with no hash, because a
	// grants document names no version of its policy and the CA takes the version and hash from its first head.
	Anchor  policydoc.Anchor `json:"anchor"`
	Expires int64            `json:"expires,omitempty"`
	Server  string           `json:"server,omitempty"`
	Target  `json:"-"`
}

// Result is the public half of the CA's 2 keys, as key lines. The CA key is the policy's routine_ca, and the relay key is the
// one in ca_host.relay_key.
type Result = cacmd.Keys

// maxSpec bounds the Spec that [ReadSpec] reads: at most 16 admin keys of 1 KiB each, with the room that JSON adds.
const maxSpec = 64 << 10

// MaxSpec is [maxSpec] for the 1 caller outside this package.
const MaxSpec = maxSpec

// ReadSpec reads the 1 JSON object of a [Spec] from r, and refuses an unknown field, a key twice, and anything after the
// object. It judges nothing else: [Start] holds the Spec to its checks.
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

// The refusals that apply tells apart, each matched with [errors.Is].
var (
	ErrPlatform = errors.New("cahost: this machine is not Linux with systemd and an installed tlmaccess-ca")
	ErrNoTPM    = errors.New("cahost: TPM custody needs the " + tssGroup + " group and the TPM's device, and this machine lacks one")
	// ErrKeyLost is a start whose key pair is not the one that the server reported. A new key is never made then, because it
	// would change the CA that the owner's policy names.
	ErrKeyLost = errors.New("cahost: a key of the pair that this server reported is gone, so run `tilism ca uninstall SERVER`, and then name this server or another as the routine CA again")
	// ErrTPMKeygen is a usable TPM that failed to make the CA key. No file key is made in its place, because the owner's
	// tool takes file custody to mean a server with no TPM.
	ErrTPMKeygen = errors.New("cahost: the TPM failed to make the routine CA key")
)

// ExitKeyLost is the exit code of tlmaccess-ca for a lost key: --start gives it for [ErrKeyLost], and --init and --keys give it
// for a TPM key file that its chip refuses to load ([tpmkey.ErrLoad]). --start and --keygen read it as the same lost key.
const ExitKeyLost = 6

// ExitNoFirstHead is the exit code of a serving CA whose seed passes no first head yet. The CA's unit names it in
// RestartPreventExitStatus, since only a new head or seed puts it right and a restart would only ask again.
const ExitNoFirstHead = 8

// ExitNotInstalled is the exit code of tlmaccess-ca --installed for a machine that runs no CA, so that a caller tells it from
// the 1 of an error. [ErrNoTPM]'s code is 3 as well, but --installed gives every error 1, so the 2 meanings of 3 never reach
// one caller.
const ExitNotInstalled = 3

// Start runs this machine's routine CA with the key pair that [Keygen] made, as root, once the server's applied document names that
// pair. The config is moved into place only once the keys are checked to be the spec's pair, and a unit that fails to start takes the
// config away again, so that the next run tries again.
func Start(ctx context.Context, s Spec) error {
	l, ex := s.machine()
	cfg := s.config(l)
	acct, err := preflight(l, cfg, s.seed())
	if err != nil {
		return err
	}
	if acct, err = ensureAccount(ctx, ex, l, s.Custody, acct, true); err != nil {
		return err
	}
	ca := owner{int(acct.UID), int(acct.GID)}
	if err := ensureDir(l.StateDir, 0o700, ca); err != nil {
		return err
	}
	if err := stageConfig(l, cfg, ca); err != nil {
		return err
	}
	if err := initKeys(ctx, ex, l, acct, s.seed(), Result{CA: s.CA, Relay: s.Relay}); err != nil {
		return errors.Join(err, removeIfThere(tempName(l.ConfigFile())))
	}
	if err := commitFile(l.ConfigFile()); err != nil {
		return err
	}
	if err := enableUnit(ctx, ex); err != nil {
		return errors.Join(err, removeIfThere(l.ConfigFile()))
	}
	return nil
}

// Stop stops this machine's routine CA and keeps its key pair, its account and its state. It stops and disables the unit
// before it removes the config, so that a config in place always means a CA that may run, and a failed stop is tried again
// by the next run.
func Stop(ctx context.Context, t Target) error {
	l, ex := t.machine()
	if err := checkLayout(l); err != nil {
		return err
	}
	if err := disableUnit(ctx, ex, l); err != nil {
		return err
	}
	for _, p := range []string{l.ConfigFile(), tempName(l.ConfigFile())} {
		if err := removeIfThere(p); err != nil {
			return err
		}
	}
	return nil
}

// config is the CA's config file for the layout. The key files sit in the state directory, which only the CA user may
// reach.
func (s Spec) config(l Layout) cacmd.Config {
	return cacmd.Config{
		CoordinatorURL: s.CoordinatorURL, CoordinatorPin: s.CoordinatorPin, CoordinatorRoot: s.CoordinatorRoot, Tenant: s.Tenant,
		KeyCustody: s.Custody, CAKeyFile: l.CAKeyFile(), RelayKeyFile: l.RelayKeyFile(), StateDir: l.StateDir,
		StatusFile: l.StatusFile,
	}
}

func (s Spec) seed() cacmd.Seed {
	return cacmd.Seed{Keys: s.Anchor.Keys, Threshold: s.Anchor.Threshold, Expires: s.Expires, Server: s.Server}
}

// preflight makes every refusal of a start that needs no write, and returns the CA's account.
func preflight(l Layout, cfg cacmd.Config, seed cacmd.Seed) (Account, error) {
	if err := cfg.Validate(); err != nil {
		return Account{}, fmt.Errorf("cahost: %w", err)
	}
	if err := seed.Check(); err != nil {
		return Account{}, fmt.Errorf("cahost: %w", err)
	}
	if err := checkMachine(l); err != nil {
		return Account{}, err
	}
	if cfg.KeyCustody == cacmd.CustodyTPM {
		if err := checkTPM(l); err != nil {
			return Account{}, err
		}
	}
	acct, exists, err := judgedAccount(l)
	switch {
	case err != nil:
		return Account{}, err
	case !exists:
		return Account{}, fmt.Errorf("%w: there is no account %s", ErrKeyLost, User)
	}
	return acct, checkKeysThere(l)
}

// checkMachine refuses a layout that is not plain ([checkLayout]) and a machine that can't run a CA ([checkPlatform]), the
// first refusals of every root mode that makes or runs a CA.
func checkMachine(l Layout) error {
	if err := checkLayout(l); err != nil {
		return err
	}
	return checkPlatform(l)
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
	for _, f := range []string{l.Binary, l.UnitFile()} {
		if fi, err := os.Stat(f); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: there is no file %s", ErrPlatform, f)
		}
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

func checkKeysThere(l Layout) error {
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
			"--comment", "Tilism Access routine CA (no login)", User,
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

// initKeys runs the CA's own --init as the CA user over the staged config, and refuses keys that are not want, the pair
// that the server reported.
func initKeys(ctx context.Context, ex Exec, l Layout, acct Account, seed cacmd.Seed, want Result) error {
	stdin, err := json.Marshal(seed)
	if err != nil {
		return fmt.Errorf("cahost: %w", err)
	}
	out, err := ex.Run(ctx, Command{Program: l.Binary, Args: []string{"--init", "--config", tempName(l.ConfigFile())}, Stdin: stdin, As: &acct})
	if err = lostKeyOf(err); err != nil {
		return err
	}
	keys, err := cacmd.ParseKeys(out)
	switch {
	case err != nil:
		return fmt.Errorf("cahost: %w", err)
	case keys != want:
		return fmt.Errorf("%w: the keys in %s are not the pair that the start names", ErrKeyLost, l.StateDir)
	}
	return nil
}

// lostKeyOf is err with [ErrKeyLost] added when it is the CA user's run exiting with [ExitKeyLost].
func lostKeyOf(err error) error {
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == ExitKeyLost {
		return fmt.Errorf("%w: %w", ErrKeyLost, err)
	}
	return err
}

// enableUnit enables and restarts the CA's unit by asking systemd, which writes its own links, so it works inside apply's
// sandbox, where /etc/systemd is read-only.
func enableUnit(ctx context.Context, ex Exec) error {
	for _, args := range [][]string{{"enable", calayout.UnitName}, {"restart", calayout.UnitName}} {
		if _, err := ex.Run(ctx, Command{Program: "systemctl", Args: args}); err != nil {
			return fmt.Errorf("systemctl %s: %w", args[0], err)
		}
	}
	return nil
}

func disableUnit(ctx context.Context, ex Exec, l Layout) error {
	switch _, err := os.Lstat(l.UnitFile()); {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("cahost: %w", err)
	}
	_, err := ex.Run(ctx, Command{Program: "systemctl", Args: []string{"disable", "--now", calayout.UnitName}})
	return err
}

// Installed is [calayout.Installed] of the target's layout, which is the 1 answer to whether a CA runs on this machine.
func Installed(t Target) (bool, error) {
	l, _ := t.machine()
	return calayout.Installed(l)
}
