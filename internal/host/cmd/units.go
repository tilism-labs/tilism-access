//go:build unix

package cmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// The units that install-units arms. runner's allowlist permits `enable --now` and `start` of only these 3, so
// tlmaccess-syncd.service is written and never started here: install.sh does that.
const (
	applyService = Name + ".service"
	applyPath    = Name + ".path"
	applyTimer   = Name + ".timer"
)

const unitMode = 0o644

type installed struct {
	Changed []string `bundle:"changed"`
	V       uint64   `bundle:"v"`
}

// installUnits writes the units that this binary carries to Env.UnitDir and then arms apply's triggers. The source is the
// binary and never a path, because the binary was verified before it ran, and `daemon-reload` runs every time so that a
// run whose reload failed after the writes is repaired by the next one.
func installUnits(ctx context.Context, e Env, args []string) error {
	if err := flags(flag.NewFlagSet("install-units", flag.ContinueOnError), args); err != nil {
		return err
	}
	if e.UnitDir == "" {
		return errors.New("this platform has no systemd unit directory")
	}
	facts, err := e.Facts()
	if err != nil {
		return err
	}
	if !facts.Systemd {
		return errors.New("this server does not run systemd, so there are no units to install")
	}
	changed, err := staleUnits(e.UnitDir, e.Units)
	if err != nil {
		return err
	}
	for _, name := range changed {
		raw, err := fs.ReadFile(e.Units, name)
		if err != nil {
			return fmt.Errorf("read unit %s: %w", name, err)
		}
		if err := e.Run.WriteFile(filepath.Join(e.UnitDir, name), raw, unitMode); err != nil {
			return fmt.Errorf("write unit %s: %w", name, err)
		}
	}
	if err := systemctl(ctx, e, "daemon-reload"); err != nil {
		return err
	}
	for _, unit := range []string{applyPath, applyTimer} {
		if err := systemctl(ctx, e, "enable", "--now", unit); err != nil {
			return err
		}
	}
	if err := systemctl(ctx, e, "start", applyService); err != nil {
		return fmt.Errorf("%w; see: journalctl -u %s", err, applyService)
	}
	return answer(e, &installed{Changed: changed, V: outputVersion})
}

func systemctl(ctx context.Context, e Env, args ...string) error {
	if err := e.Run.Run(runner.Cmd{Ctx: ctx, Name: "systemctl", Args: args}); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// staleUnits names, in name order, the units of units that dir does not hold byte for byte. A name that is a link or not
// a regular file in dir is an error and never followed, so that a masked unit (a link to /dev/null) is left for a person
// to unmask.
func staleUnits(dir string, units fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(units, ".")
	if err != nil {
		return nil, fmt.Errorf("list this binary's units: %w", err)
	}
	host := regfile.FS(dir)
	var stale []string
	for _, entry := range entries {
		name := entry.Name()
		want, err := fs.ReadFile(units, name)
		if err != nil {
			return nil, fmt.Errorf("read this binary's unit %s: %w", name, err)
		}
		have, err := readInstalled(host, name, len(want))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read the installed unit %s: %w", name, err)
		}
		if err != nil || !bytes.Equal(have, want) {
			stale = append(stale, name)
		}
	}
	return stale, nil
}

// readInstalled is the file name in host, cut at 1 byte more than want, so that a longer file differs without being read
// whole.
func readInstalled(host fs.FS, name string, want int) ([]byte, error) {
	f, err := regfile.OpenNoFollow(host, name)
	if err != nil {
		return nil, err
	}
	return regfile.Read(f, name, int64(want)+1)
}
