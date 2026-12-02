// Package calayout is where a routine CA lives on a machine, and the 1 answer to whether a machine is one. It is a leaf that imports
// no CA code, no TPM library and no daemon, so that the owner's tool and the agent's can ask [Installed] without linking what installs
// or runs a CA.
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
	// StateDir is the CA user's directory on a machine. It sits in the host service's spool directory, because apply makes
	// it from inside its own unit, whose sandbox writes there and not in the rest of /var/lib.
	StateDir = "/var/lib/tilism-access/ca"
)

// Layout is where the CA lives on a machine, and the operating system's files that the install reads.
type Layout struct {
	// StateDir is the CA user's 0700 directory: its keys, lock, spends and the owner's anchor and policy head.
	StateDir string
	// LegacyStateDir is the state directory that `tilism ca host` installed before the pair moved into the spool. It may
	// still hold an old CA's keys, and only an uninstall reads it.
	LegacyStateDir string
	// ConfigDir is root's directory of the CA's config, a private file of the CA user.
	ConfigDir string
	// Binary is the installed tlmaccess-ca, which the install runs as the CA user and never writes.
	Binary string
	// UnitDir is where systemd reads the unit from, and SystemdRun is the directory that exists while systemd is the
	// running init.
	UnitDir, SystemdRun string
	// StatusFile is where the running CA says which head it holds, and Record is apply's state/ca-keys.json, the public
	// half of the pair that the CA's uninstall removes with the keys.
	StatusFile, Record string
	// TPMDevice is the TPM's resource-manager device. [DefaultLayout] leaves it empty, and [Installed] never reads it.
	TPMDevice                string
	Passwd, Group, LoginDefs string
}

// DefaultLayout is the layout of a machine, without its TPM device.
func DefaultLayout() Layout {
	return Layout{
		StateDir: StateDir, LegacyStateDir: "/var/lib/" + User, ConfigDir: "/etc/" + User, Binary: packaging.LinuxSbin + "/" + BinaryName,
		UnitDir: "/etc/systemd/system", SystemdRun: "/run/systemd/system",
		StatusFile: packaging.CAStatusFile, Record: filepath.Join(filepath.Dir(StateDir), "state", "ca-keys.json"),
		Passwd: "/etc/passwd", Group: "/etc/group", LoginDefs: "/etc/login.defs",
	}
}

func (l Layout) ConfigFile() string { return filepath.Join(l.ConfigDir, configName) }

func (l Layout) UnitFile() string { return filepath.Join(l.UnitDir, UnitName) }

func (l Layout) CAKeyFile() string { return filepath.Join(l.StateDir, CAKeyName) }

func (l Layout) RelayKeyFile() string { return filepath.Join(l.StateDir, relayKeyName) }

// Installed is whether a routine CA runs on this machine: whether its config is in place, which only a start leaves and a
// stop removes after it has stopped the unit. Every Linux server holds the CA's account, state directory, key pair and
// unit, so none of those counts.
func Installed(l Layout) (bool, error) {
	switch _, err := os.Lstat(l.ConfigFile()); {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("calayout: %w", err)
	}
}
