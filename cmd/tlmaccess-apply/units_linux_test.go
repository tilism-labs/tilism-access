package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/cmd"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/packaging"
)

const etcDir = "/etc/tilism-access"

func TestTheUnitsNameThePathsAndAccountThisBinaryUses(t *testing.T) {
	profile, err := platform.DecodeProfile(linux.OS(func(string) bool { return false }).Variants[0].Profile)
	if err != nil {
		t.Fatal(err)
	}
	const sbin, applyUnit = packaging.LinuxSbin + "/", cmd.Name + ".service"
	equals := func(got, want string) bool { return got == want }
	for _, r := range []struct {
		unit, section, key, want string
		match                    func(got, want string) bool
	}{
		{applyUnit, "Unit", "Description", cmd.Description, equals},
		{applyUnit, "Service", "ExecStart", sbin + cmd.Name + " run", equals},
		// The write set is exact, so that a path added to what root apply can write fails here.
		{applyUnit, "Service", "ReadWritePaths", "/etc /home /var/log /var/mail /var/spool/mail " + spoolBase, equals},
		{applyUnit, "Service", "RuntimeDirectory", strings.TrimPrefix(profile.PrivsepDir, "/run/"), equals},
		{cmd.Name + ".path", "Path", "PathChanged", spoolBase + "/inbox", equals},
		{cmd.Name + ".path", "Path", "Unit", applyUnit, equals},
		{cmd.Name + ".timer", "Timer", "Unit", applyUnit, equals},
		{"tlmaccess-syncd.service", "Service", "User", syncUser, equals},
		{"tlmaccess-syncd.service", "Service", "Group", syncUser, equals},
		{"tlmaccess-syncd.service", "Service", "ExecStart", "-base " + spoolBase, strings.HasSuffix},
		{"tlmaccess-syncd.service", "Service", "ReadWritePaths", spoolBase, equals},
		{"tlmaccess-syncd.service", "Service", "InaccessiblePaths", "-" + etcDir + " -" + spoolBase + "/state -" + filepath.Dir(cmd.CAKeyFiles(spoolBase)[0]), equals},
	} {
		units, err := packaging.ReadUnit(r.unit)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := packaging.Value(units, r.section, r.key); !r.match(got, r.want) {
			t.Errorf("%s [%s] %s = %q, which does not match %q", r.unit, r.section, r.key, got, r.want)
		}
	}
}
