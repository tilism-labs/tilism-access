//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/packaging"
)

// confinement is what a verb runs under when root runs it on a host with systemd: a re-exec under systemd-run with the
// properties of apply's own unit, so that a by-hand one-shot is denied the network as the timer's run is.
type confinement uint8

const (
	// confined is the zero value, so that a verb which leaves the field out fails closed.
	confined confinement = iota
	// confinedSharingTmp is confined without PrivateTmp, for verify-release, which reads a release uploaded to a
	// directory under /tmp that a private /tmp would hide.
	confinedSharingTmp
	// neverConfined is a verb that does no root work, and install-units, whose writes to /etc/systemd the sandbox forbids.
	neverConfined
)

var notProperties = []string{"Type", "ExecStart", "TimeoutStartSec", "Environment"}

// applyCgroup is the end of a cgroup path that belongs to apply's own unit, or to a one-shot that this binary started.
var applyCgroup = regexp.MustCompile("/" + regexp.QuoteMeta(Name) + `(?:-oneshot-[0-9]+)?\.service$`)

// inApplyUnit is whether cgroup, the text of /proc/self/cgroup, puts the process in apply's unit or a one-shot of it. This
// is the only guard against a re-exec loop, and it needs no bound, because systemd puts the child in the transient unit
// before it runs.
func inApplyUnit(cgroup []byte) bool { return applyCgroup.MatchString(linux.SystemdCgroup(cgroup)) }

const systemBusSocket = "/run/dbus/system_bus_socket"

// errNoBus is the refusal of a host whose systemd has no system bus, and it never falls back to running unconfined.
var errNoBus = errors.New("this host's systemd has no D-Bus system bus, which tlmaccess-apply's confined commands need; install dbus")

// refusal is why a verb that must be confined is not run: nothing runs unconfined because a check could not be made.
func refusal(why error) error { return fmt.Errorf("refusing to run without network denial: %w", why) }

// confineNeeded is whether this process must re-exec before it runs a confined verb: on systemd, and not already in
// apply's unit. It never selects a platform, so a host that no platform variant admits is confined all the same.
func confineNeeded(e Env) (bool, error) {
	systemd, err := e.Systemd()
	if err != nil {
		return false, refusal(fmt.Errorf("tell whether systemd runs: %w", err))
	}
	if !systemd {
		return false, nil
	}
	cgroup, err := e.Cgroup()
	if err != nil {
		return false, refusal(fmt.Errorf("read this process's cgroup: %w", err))
	}
	return !inApplyUnit(cgroup), nil
}

// confine re-execs verb name under systemd-run with the properties of the apply unit that this binary carries, never those
// of the installed one, so that a stale unit cannot loosen a one-shot. It refuses when this process is not the installed
// binary, so a copy run from elsewhere never quietly becomes the installed build.
func confine(ctx context.Context, e Env, name string, args []string, c confinement) int {
	err := reexec(ctx, e, name, args, c)
	if code, ok := runner.ExitCode(err); ok && code > 0 {
		return code
	}
	if err != nil {
		return fail(e, name, err)
	}
	return exitOK
}

func reexec(ctx context.Context, e Env, name string, args []string, c confinement) error {
	if _, err := e.Run.Path("systemd-run"); err != nil {
		return refusal(err)
	}
	if !e.Exists(systemBusSocket) {
		return errNoBus
	}
	self, err := e.Run.Path(Name)
	if err != nil {
		return refusal(err)
	}
	if same, err := e.IsSelf(self); err != nil || !same {
		return refusal(errors.Join(fmt.Errorf("this process is not the installed %s", self), err))
	}
	argv, err := oneShotArgv(e.Units, self, name, args, c, e.SudoUser)
	if err != nil {
		return refusal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	call := runner.Cmd{Ctx: ctx, Name: "systemd-run", Args: argv, Stdout: e.Stdout, Stderr: e.Stderr}
	if runner.OneShotReadsStdin(name) {
		call.Stdin = e.Stdin
	}
	return e.Run.Run(call)
}

// oneShotArgv passes sudoUser as the child's SUDO_USER only when [hostanchor.ValidInstallUser] would take it, so the child
// otherwise has none.
func oneShotArgv(units fs.FS, self, verb string, args []string, c confinement, sudoUser string) ([]string, error) {
	raw, err := fs.ReadFile(units, applyService)
	if err != nil {
		return nil, err
	}
	service, err := packaging.ParseUnit(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", applyService, err)
	}
	argv := []string{"--pipe", "--wait", "--quiet", "--collect", fmt.Sprintf("--unit=%s-oneshot-%d.service", Name, os.Getpid())}
	for _, d := range service {
		if d.Section == "Service" && !slices.Contains(notProperties, d.Key) && (d.Key != "PrivateTmp" || c != confinedSharingTmp) {
			argv = append(argv, "-p", d.Key+"="+d.Value)
		}
	}
	// RuntimeMaxSec stands for the unit's TimeoutStartSec: systemd ends a one-shot at the outer deadline even when the
	// waiting systemd-run is gone, so a child stuck on a hung disk cannot hold the state lock for ever.
	argv = append(argv, "-p", fmt.Sprintf("RuntimeMaxSec=%d", int(RunTimeout/time.Second)))
	env, _ := packaging.Value(service, "Service", "Environment")
	for _, word := range strings.Fields(env) {
		argv = append(argv, "--setenv="+word)
	}
	if hostanchor.ValidInstallUser(sudoUser) {
		argv = append(argv, "--setenv=SUDO_USER="+sudoUser)
	}
	return append(append(argv, "--", self, verb), args...), nil
}
