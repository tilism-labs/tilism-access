// Package calayout is where a routine CA lives on a machine, and the 1 answer to whether a machine is one. It is a leaf that
// imports no CA code, no TPM library and no daemon, so that the owner's tool and the agent's can ask [Installed] without
// linking what installs or runs a CA.
package calayout

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/packaging"
)

const (
	// User is the CA's OS user and group. It has no login shell and no home.
	User     = "tlmaccess-ca"
	UnitName = "tlmaccess-ca.service"
	// CAKeyName is the CA key's file under both custodies. The name is the same on purpose: a re-run that asks for the other
	// custody then finds the file and refuses, where another name would make a second key beside the first and swap the CA
	// silently.
	CAKeyName    = "ca.key"
	relayKeyName = "relay.key"
	configName   = "ca.json"
	BinaryName   = "tlmaccess-ca"
)

// Layout is where the CA lives on a machine, and the operating system's files that the install reads.
type Layout struct {
	// StateDir is the CA user's 0700 directory: its keys, lock, spends and the owner's anchor and policy head.
	StateDir string
	// ConfigDir is root's directory of the CA's config, a private file of the CA user.
	ConfigDir string
	// Binary is the installed tlmaccess-ca, which the install runs as the CA user and never writes.
	Binary string
	// UnitDir is where systemd reads the unit from, and SystemdRun is the directory that exists while systemd is the
	// running init.
	UnitDir, SystemdRun string
	// TPMDevice is the TPM's resource-manager device. [DefaultLayout] leaves it empty, and [Installed] never reads it.
	TPMDevice                string
	Passwd, Group, LoginDefs string
}

// DefaultLayout is the layout of a machine, without its TPM device.
func DefaultLayout() Layout {
	return Layout{
		StateDir: "/var/lib/" + User, ConfigDir: "/etc/" + User, Binary: packaging.LinuxSbin + "/" + BinaryName,
		UnitDir: "/etc/systemd/system", SystemdRun: "/run/systemd/system",
		Passwd: "/etc/passwd", Group: "/etc/group", LoginDefs: "/etc/login.defs",
	}
}

func (l Layout) ConfigFile() string { return filepath.Join(l.ConfigDir, configName) }

func (l Layout) UnitFile() string { return filepath.Join(l.UnitDir, UnitName) }

func (l Layout) CAKeyFile() string { return filepath.Join(l.StateDir, CAKeyName) }

func (l Layout) RelayKeyFile() string { return filepath.Join(l.StateDir, relayKeyName) }

// Installed is whether any part of the CA's layout is on this machine: its unit, config, state directory or user. A
// half-done install or uninstall counts, so that the owner's tool says what is there before it makes the machine anything
// else.
func Installed(l Layout) (bool, error) {
	for _, p := range []string{l.UnitFile(), l.ConfigFile(), l.StateDir} {
		_, err := os.Lstat(p)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, os.ErrNotExist):
			return false, fmt.Errorf("calayout: %w", err)
		}
	}
	// The account is the last thing that an uninstall removes, so one that is left is a removal that did not finish.
	switch _, err := l.Lookup(User); {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNoAccount):
		return false, nil
	default:
		return false, err
	}
}
