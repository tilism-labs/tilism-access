package main

import (
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/freebsd"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

// The systemd unit directory is none, because FreeBSD has no systemd and install-units refuses. The OS family whose
// root-reaching groups the scan judges by is fixed by the build, and no document can change it.
const (
	spoolBase = "/var/db/tilism-access"
	syncUser  = "_tilism-access"
	unitDir   = ""
	family    = rootgroups.FreeBSD
)

func cgroup() ([]byte, error) { return nil, nil }

func systemdRuns(*runner.Host) (bool, error) { return false, nil }

func osDefinition(*runner.Tools) platform.OS { return freebsd.OS() }
