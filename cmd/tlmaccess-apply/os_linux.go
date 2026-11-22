package main

import (
	"os"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// The OS family whose root-reaching groups the scan judges by is fixed by the build, and no document can change it.
const (
	spoolBase = "/var/lib/tilism-access"
	syncUser  = "tilism-access"
	unitDir   = "/etc/systemd/system"
	family    = rootgroups.Linux
)

func cgroup() ([]byte, error) { return os.ReadFile("/proc/self/cgroup") }

// systemdRuns is whether systemd is PID 1, which decides whether a root verb is confined. It asks the init system alone, so
// a host that no platform variant admits is confined all the same.
func systemdRuns(run *runner.Host) (bool, error) {
	return linux.SystemdRuns(platform.RootOwned(regfile.FS("/"), rootowned.ReadProblem), runner.NewTools(run).Have)
}

func osDefinition(tools *runner.Tools) platform.OS { return linux.OS(tools.Have) }
