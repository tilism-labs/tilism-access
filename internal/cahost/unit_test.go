package cahost

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
	"github.com/tilism-labs/tilism-access/packaging"
)

var seccompBacked = []string{
	"LockPersonality", "MemoryDenyWriteExecute", "PrivateDevices", "ProtectClock", "ProtectHostname", "ProtectKernelTunables",
	"ProtectKernelModules", "ProtectKernelLogs", "RestrictAddressFamilies", "RestrictNamespaces", "RestrictRealtime",
	"RestrictSUIDSGID", "SystemCallArchitectures", "SystemCallFilter", "SystemCallLog",
}

// deniesCapset is whether the SystemCallFilter lines leave capset denied: no allow line follows the last "~" line that names
// capset, since systemd lets any later allow line or group put capset back.
func deniesCapset(lines []string) bool {
	denied := false
	for _, line := range lines {
		list, deny := strings.CutPrefix(line, "~")
		switch {
		case !deny:
			denied = false
		case slices.Contains(strings.Fields(list), "capset"):
			denied = true
		}
	}
	return denied
}

func switchedOn(value string) bool {
	return slices.Contains([]string{"1", "yes", "y", "true", "t", "on"}, strings.ToLower(value))
}

func leaksCapset(directives []packaging.Directive) bool {
	_, user := packaging.Value(directives, "Service", "User")
	dynamic, _ := packaging.Value(directives, "Service", "DynamicUser")
	if !user && !switchedOn(dynamic) {
		return false
	}
	seccomp := slices.ContainsFunc(seccompBacked, func(key string) bool { _, ok := packaging.Value(directives, "Service", key); return ok })
	return seccomp && !deniesCapset(packaging.Values(directives, "Service", "SystemCallFilter"))
}

func TestTheCapsetGuardReadsAUnitAsSystemdDoes(t *testing.T) {
	const filter = "SystemCallFilter=@system-service\n"
	for _, tc := range []struct {
		name, service string
		leaks         bool
	}{
		{"a user and a deny line", "User=x\n" + filter + "SystemCallFilter=~capset\n", false},
		{"a user and no deny line", "User=x\n" + filter, true},
		{"an allow line after the deny line", "User=x\n" + filter + "SystemCallFilter=~capset\nSystemCallFilter=capset\n", true},
		{"a group line after the deny line", "User=x\n" + filter + "SystemCallFilter=~capset\nSystemCallFilter=@privileged\n", true},
		{"a deny line after the allow line", "User=x\n" + filter + "SystemCallFilter=capset\nSystemCallFilter=~capset\n", false},
		{"a dynamic user and no deny line", "DynamicUser=yes\n" + filter, true},
		{"a dynamic user spelled as systemd's parser takes it", "DynamicUser=Yes\n" + filter, true},
		{"a dynamic user switched off", "DynamicUser=no\n" + filter, false},
		{"no user", filter, false},
		{"a user and no seccomp", "User=x\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directives, err := packaging.ParseUnit([]byte("[Service]\n" + tc.service))
			if err != nil {
				t.Fatal(err)
			}
			if got := leaksCapset(directives); got != tc.leaks {
				t.Errorf("leaksCapset = %t, want %t", got, tc.leaks)
			}
		})
	}
}

func TestAUnitWithUserAndSeccompDeniesCapset(t *testing.T) {
	shipped := packaging.Units()
	names, err := fs.Glob(shipped, "*.service")
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string][]byte{}
	for _, name := range names {
		if texts[name], err = fs.ReadFile(shipped, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, custody := range []string{cacmd.CustodyFile, cacmd.CustodyTPM} {
		if texts[calayout.UnitName+" under "+custody+" custody"], err = unitText(DefaultLayout(), custody); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range texts {
		t.Run(name, func(t *testing.T) {
			directives, err := packaging.ParseUnit(text)
			if err != nil {
				t.Fatal(err)
			}
			if leaksCapset(directives) {
				t.Errorf("%s switches user and loads a seccomp filter, and its SystemCallFilter lines %q do not deny capset", name,
					packaging.Values(directives, "Service", "SystemCallFilter"))
			}
		})
	}
}

const absent = "\x00absent"

func TestTheCAUnitConfinesTheCAToItsState(t *testing.T) {
	l := DefaultLayout()
	l.TPMDevice = "/dev/tpmrm9"
	for _, row := range []struct {
		key, file, tpm string
	}{
		{"User", User, User},
		{"Group", User, User},
		{"ExecStart", "/usr/sbin/tlmaccess-ca --config /etc/tlmaccess-ca/ca.json", "/usr/sbin/tlmaccess-ca --config /etc/tlmaccess-ca/ca.json"},
		{"ProtectSystem", "strict", "strict"},
		{"ReadWritePaths", "/var/lib/tlmaccess-ca", "/var/lib/tlmaccess-ca"},
		{"NoNewPrivileges", "yes", "yes"},
		{"CapabilityBoundingSet", "", ""},
		{"RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6", "AF_UNIX AF_INET AF_INET6"},
		{"SocketBindDeny", "any", "any"},
		{"SystemCallFilter", "@system-service\n~capset", "@system-service\n~capset"},
		{"SystemCallArchitectures", "native", "native"},
		{"MemoryDenyWriteExecute", "yes", "yes"},
		{"ProtectProc", "invisible", "invisible"},
		{"PrivateIPC", "yes", "yes"},
		{"PrivateDevices", "yes", "no"},
		{"DevicePolicy", absent, "closed"},
		{"DeviceAllow", absent, "/dev/tpmrm9 rw"},
		{"SupplementaryGroups", absent, "tss"},
	} {
		for custody, want := range map[string]string{cacmd.CustodyFile: row.file, cacmd.CustodyTPM: row.tpm} {
			text, err := unitText(l, custody)
			if err != nil {
				t.Fatal(err)
			}
			directives, err := packaging.ParseUnit(text)
			if err != nil {
				t.Fatalf("%s: %v", custody, err)
			}
			got := absent
			if lines := packaging.Values(directives, "Service", row.key); len(lines) > 0 {
				got = strings.Join(lines, "\n")
			}
			if got != want {
				t.Errorf("under %s custody, %s = %q, want %q", custody, row.key, got, want)
			}
		}
	}
}
