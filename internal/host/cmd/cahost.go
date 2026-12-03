//go:build unix

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// CAHost is the routine CA's root modes on this server, which apply asks to make the CA's key pair, to start, stop and
// remove the CA, and whether a CA runs. Each error that apply tells apart is 1 of the errCA kinds, matched with
// [errors.Is].
type CAHost interface {
	Keygen(ctx context.Context) (hostreport.CAKeys, error)
	Start(ctx context.Context, s CAStart) error
	Stop(ctx context.Context) error
	Uninstall(ctx context.Context) error
	// Runs reports whether a CA runs on this server. An error says which of the CA and systemd did not answer, with what
	// the other said.
	Runs(ctx context.Context) (CARun, error)
	PairThere(ctx context.Context) (bool, error)
	// Held is the routine_ca line of the policy head that a running CA holds, with held false for a CA that holds no head
	// or none that apply can read. An error says why it can't be read.
	Held(ctx context.Context) (routineCA string, held bool, err error)
}

var (
	// errNoCA is a server that can't run a routine CA: not Linux with systemd, or no tlmaccess-ca or CA unit installed.
	errNoCA      = errors.New("this server can't run a routine CA")
	errCAAccount = errors.New("the account tlmaccess-ca is not one that Tilism Access made")
	errCATPM     = errors.New("the TPM failed to make the routine CA key")
	errCAKeyLost = errors.New("a key of the routine CA's pair is gone")
)

// caExitKinds maps the exit codes of tlmaccess-ca to the kinds of [CAHost]'s errors. Exit 3 is TPM custody with no usable
// TPM, which only a start meets, so it is the TPM's fault as a failed keygen is.
var caExitKinds = map[int]error{3: errCATPM, 4: errNoCA, 5: errCAAccount, 6: errCAKeyLost, 7: errCATPM}

// CAStart is what a start hands tlmaccess-ca --start on its standard input, as the JSON that cahost.Spec reads.
type CAStart struct {
	CoordinatorURL  string           `json:"coordinator_url"`
	CoordinatorPin  string           `json:"coordinator_pin"`
	CoordinatorRoot string           `json:"coordinator_root,omitempty"`
	Tenant          string           `json:"tenant"`
	Custody         string           `json:"custody"`
	CA              string           `json:"ca_pub,omitempty"`
	Relay           string           `json:"ca_relay_pub,omitempty"`
	Anchor          policydoc.Anchor `json:"anchor"`
	Expires         int64            `json:"expires,omitempty"`
	Server          string           `json:"server,omitempty"`
}

const caModeBound = 3 * time.Minute

const caOutputCap = 16 << 10

// RunnerCA is [CAHost] over the root exec allowlist. A platform whose list lacks tlmaccess-ca, and a server without the
// binary, are [errNoCA] before any process starts, and no mode runs without systemd.
type RunnerCA struct {
	Run        Runner
	StatusFile string
	KeyFiles   []string
	Systemd    func() (bool, error)
}

// CAKeyFiles is the CA key's file and the relay key's under the spool directory base, where the CA's own layout keeps
// them.
func CAKeyFiles(base string) []string {
	dir := filepath.Join(base, "ca")
	return []string{filepath.Join(dir, "ca.key"), filepath.Join(dir, "relay.key")}
}

// PairThere implements [CAHost] by an lstat of each key file, which root reads in the CA's private directory without opening
// a file.
func (r RunnerCA) PairThere(context.Context) (bool, error) {
	for _, p := range r.KeyFiles {
		switch _, err := os.Lstat(p); {
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		case err != nil:
			return false, fmt.Errorf("the routine CA's key file: %w", err)
		}
	}
	return len(r.KeyFiles) > 0, nil
}

func (r RunnerCA) Keygen(ctx context.Context) (hostreport.CAKeys, error) {
	out, err := r.mode(ctx, nil, "--keygen")
	if err != nil {
		return hostreport.CAKeys{}, err
	}
	var p struct {
		Custody string `json:"ca_custody"`
		CAPub   string `json:"ca_pub"`
		Relay   string `json:"ca_relay_pub"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		return hostreport.CAKeys{}, fmt.Errorf("tlmaccess-ca --keygen printed no pair: %w", err)
	}
	return hostreport.ParseCAKeys(p.Custody, p.CAPub, p.Relay)
}

func (r RunnerCA) Start(ctx context.Context, s CAStart) error {
	stdin, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = r.mode(ctx, stdin, "--start")
	return err
}

func (r RunnerCA) Stop(ctx context.Context) error {
	_, err := r.mode(ctx, nil, "--stop")
	return err
}

// Uninstall implements [CAHost]. Apply runs it only while it holds its state lock, so the CA takes no lock of its own.
func (r RunnerCA) Uninstall(ctx context.Context) error {
	_, err := r.mode(ctx, nil, "--uninstall", "--apply-holds-lock")
	return err
}

// caNone is the exit code of tlmaccess-ca --installed for a server where no CA runs.
const caNone = 3

type CARun struct {
	// Installed is tlmaccess-ca --installed: the config or the unit is in place, which only a start leaves.
	Installed bool
	State     string
	// Result is systemd's Result of the CA's unit, which says why a CA that exited stopped and stays the same while systemd
	// restarts it.
	Result string
}

// Active is whether systemd runs the CA's unit. A CA that exited, and one that systemd waits to restart, is not active.
func (c CARun) Active() bool { return c.State == "active" || c.State == "reloading" }

// Runs implements [CAHost] by tlmaccess-ca --installed and systemd's ActiveState and Result of the CA's unit. A server
// that can't tell whether systemd runs is an error, since a CA that may run must never read as one that does not.
func (r RunnerCA) Runs(ctx context.Context) (CARun, error) {
	switch booted, err := r.booted(); {
	case err != nil:
		return CARun{}, fmt.Errorf("whether systemd runs: %w", err)
	case !booted:
		return CARun{}, nil
	}
	var run CARun
	var errs []error
	switch err := r.exec(ctx, nil, capped.New(caOutputCap), capped.New(caOutputCap), "--installed"); {
	case err == nil:
		run.Installed = true
	case errors.Is(err, errNoCA):
	default:
		if code, exited := runner.ExitCode(err); !exited || code != caNone {
			errs = append(errs, fmt.Errorf("tlmaccess-ca --installed: %w", err))
		}
	}
	if err := r.unit(ctx, &run); err != nil {
		errs = append(errs, err)
	}
	return run, errors.Join(errs...)
}

const caUnit = "tlmaccess-ca.service"

// unit sets run's State and Result to systemd's ActiveState and Result of the CA's unit, and leaves them "" where systemctl
// is not listed or not installed. The caller has asked whether systemd is the running init.
func (r RunnerCA) unit(ctx context.Context, run *CARun) error {
	ctx, cancel := context.WithTimeout(ctx, caModeBound)
	defer cancel()
	out, errs := capped.New(caOutputCap), capped.New(caOutputCap)
	// Each line is read by its property's name, since --value would leave the 2 properties told apart only by the order in
	// which systemctl prints them.
	err := r.Run.Run(runner.Cmd{Ctx: ctx, Name: "systemctl", Args: []string{"show", "-p", "ActiveState", "-p", "Result", caUnit}, Stdout: out, Stderr: errs})
	switch {
	case errors.Is(err, runner.ErrNotAllowed), errors.Is(err, runner.ErrNotInstalled):
		return nil
	case err != nil:
		return fmt.Errorf("systemctl show %s: %w: %s", caUnit, err, bytes.TrimSpace(errs.Bytes()))
	}
	for line := range strings.Lines(string(out.Bytes())) {
		switch name, value, _ := strings.Cut(strings.TrimSpace(line), "="); name {
		case "ActiveState":
			run.State = value
		case "Result":
			run.Result = value
		}
	}
	return nil
}

// caStatusCap is the most of the status file that apply reads. The file holds 1 key line and a version, so a longer one is
// not the CA's.
const caStatusCap = 4 << 10

// Held implements [CAHost] by the CA's status file, which is there only while the CA runs. The tlmaccess-ca account writes
// it, so apply opens it without following a link and reads at most [caStatusCap], and a link, a non-regular, longer or
// unparsable file reads as no file, with an error.
func (r RunnerCA) Held(context.Context) (string, bool, error) {
	dir, name := filepath.Split(r.StatusFile)
	f, err := regfile.OpenNoFollow(regfile.FS(dir), name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("the routine CA's status file: %w", err)
	}
	raw, err := regfile.Read(f, r.StatusFile, caStatusCap+1)
	if err == nil && len(raw) > caStatusCap {
		err = fmt.Errorf("it is over %d bytes", caStatusCap)
	}
	var st struct {
		RoutineCA string `json:"routine_ca"`
		Version   uint64 `json:"version"`
		V         int    `json:"v"`
	}
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		err = dec.Decode(&st)
		if _, next := dec.Token(); err == nil && !errors.Is(next, io.EOF) {
			err = errors.New("it holds more than 1 JSON value")
		}
	}
	if err == nil && (st.V != 1 || st.Version == 0) {
		err = fmt.Errorf("it is of v %d at version %d, and apply reads v 1 at a version", st.V, st.Version)
	}
	if err != nil {
		return "", false, fmt.Errorf("the routine CA's status file: %w", err)
	}
	return st.RoutineCA, true, nil
}

// mode runs tlmaccess-ca with stdin and the args of a mode under [caModeBound], and returns its standard output. A
// failure is the kind of its exit code, with the 1 line that the CA said on stderr.
func (r RunnerCA) mode(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	out, errs := capped.New(caOutputCap), capped.New(caOutputCap)
	err := r.exec(ctx, stdin, out, errs, args...)
	if err == nil || errors.Is(err, errNoCA) {
		return out.Bytes(), err
	}
	said := bytes.TrimSpace(errs.Bytes())
	if code, exited := runner.ExitCode(err); exited {
		if kind, ok := caExitKinds[code]; ok {
			return nil, fmt.Errorf("%w: %s", kind, said)
		}
	}
	return nil, fmt.Errorf("tlmaccess-ca %s: %w: %s", strings.Join(args, " "), err, said)
}

// exec runs tlmaccess-ca with args under [caModeBound]. A server whose init is not systemd or can't be told, a platform whose allowlist lacks
// the binary, and a server where it is not installed are [errNoCA], and the first starts no process.
func (r RunnerCA) exec(ctx context.Context, stdin []byte, out, errs *capped.Writer, args ...string) error {
	switch booted, err := r.booted(); {
	case err != nil:
		return fmt.Errorf("%w: whether systemd runs: %w", errNoCA, err)
	case !booted:
		return fmt.Errorf("%w: systemd is not the running init", errNoCA)
	}
	ctx, cancel := context.WithTimeout(ctx, caModeBound)
	defer cancel()
	c := runner.Cmd{Ctx: ctx, Name: caBinary, Args: args, Stdout: out, Stderr: errs}
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	err := r.Run.Run(c)
	if errors.Is(err, runner.ErrNotAllowed) || errors.Is(err, runner.ErrNotInstalled) {
		return fmt.Errorf("%w: %w", errNoCA, err)
	}
	return err
}

// booted is whether systemd is the running init, under which alone a CA runs, and an error when that can't be told. A
// RunnerCA with no Systemd runs no CA.
func (r RunnerCA) booted() (bool, error) {
	if r.Systemd == nil {
		return false, nil
	}
	return r.Systemd()
}

const caBinary = "tlmaccess-ca"
