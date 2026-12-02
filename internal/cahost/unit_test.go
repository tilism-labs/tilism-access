package cahost

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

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
	if _, ok := texts[calayout.UnitName]; !ok {
		t.Fatalf("the release ships no %s", calayout.UnitName)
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
	directives, err := packaging.ReadUnit(calayout.UnitName)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		section, key, want string
	}{
		{"Unit", "ConditionPathExists", l.ConfigFile()},
		{"Service", "User", User},
		{"Service", "Group", User},
		{"Service", "ExecStart", l.Binary + " --config " + l.ConfigFile()},
		{"Service", "RestartPreventExitStatus", strconv.Itoa(ExitNoFirstHead)},
		{"Service", "ProtectSystem", "strict"},
		{"Service", "ReadWritePaths", l.StateDir},
		{"Service", "RuntimeDirectory", strings.TrimPrefix(filepath.Dir(l.StatusFile), "/run/")},
		{"Service", "RuntimeDirectoryMode", "0755"},
		{"Service", "NoNewPrivileges", "yes"},
		{"Service", "CapabilityBoundingSet", ""},
		{"Service", "RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"},
		{"Service", "SocketBindDeny", "any"},
		{"Service", "SystemCallFilter", "@system-service\n~capset"},
		{"Service", "SystemCallArchitectures", "native"},
		{"Service", "MemoryDenyWriteExecute", "yes"},
		{"Service", "ProtectProc", "invisible"},
		{"Service", "PrivateIPC", "yes"},
		{"Service", "DevicePolicy", "closed"},
		{"Service", "DeviceAllow", l.TPMDevice + " rw"},
		{"Service", "ReadOnlyPaths", "/dev"},
		{"Service", "NoExecPaths", "/dev"},
		{"Service", "SupplementaryGroups", absent},
	} {
		got := absent
		if lines := packaging.Values(directives, row.section, row.key); len(lines) > 0 {
			got = strings.Join(lines, "\n")
		}
		if got != row.want {
			t.Errorf("%s = %q, want %q", row.key, got, row.want)
		}
	}
}
