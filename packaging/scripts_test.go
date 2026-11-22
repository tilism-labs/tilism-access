package packaging_test

import (
	_ "embed"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/host/cmd"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/packaging"
)

//go:embed install.sh
var installScript string

var (
	namespaceAssignment = regexp.MustCompile(`(?m)^NAMESPACE=(\S+)$`)
	keygenNamespaceFlag = regexp.MustCompile(`ssh-keygen -Y verify[^\n]*\s-n\s+(\S+)`)
)

// A signature that install.sh checks in another namespace than the one that releases are signed in would refuse every
// release, or accept one that was signed for another purpose.
func TestInstallScriptVerifiesInTheReleaseNamespace(t *testing.T) {
	assigned := namespaceAssignment.FindAllStringSubmatch(installScript, -1)
	if len(assigned) != 1 || assigned[0][1] != release.Namespace {
		t.Fatalf("install.sh assigns NAMESPACE %q, want exactly 1 assignment of %q", assigned, release.Namespace)
	}
	flags := keygenNamespaceFlag.FindAllStringSubmatch(installScript, -1)
	if len(flags) == 0 {
		t.Fatal("install.sh passes no -n to ssh-keygen -Y verify")
	}
	for _, f := range flags {
		if strings.Trim(f[1], `"`) != "$NAMESPACE" {
			t.Errorf("install.sh passes -n %s to ssh-keygen -Y verify, and it must be %q so that the 1 assignment owns the namespace", f[1], "$NAMESPACE")
		}
	}
}

// A script that installs or removes the binaries in another directory than the units' ExecStart names would leave a
// stale binary that nothing runs, or remove none.
func TestScriptsInstallWhereTheUnitsRun(t *testing.T) {
	check(t, []row{
		{linuxInstall, "SBIN=", "SBIN=" + packaging.LinuxSbin},
		{linuxUninstall, "SBIN=", "SBIN=" + packaging.LinuxSbin},
	})
}

func TestInstallEndsOnItsReasonAfterRestartingWhatItStopped(t *testing.T) {
	const repeat = `[ -z "$REASON" ] || printf 'install.sh: %s\n' "$REASON" >&2`
	check(t, []row{{linuxInstall, "REASON=$*", "REASON=$*"}, {linuxInstall, `"$REASON"`, repeat}})
	restart, again := strings.Index(installScript, `"${INIT}_start_units"`), strings.Index(installScript, repeat)
	if restart < 0 || again < restart {
		t.Errorf("install.sh says its reason again at offset %d, want it after the restart at offset %d", again, restart)
	}
}

func TestInstallScriptLooksForToolsWhereApplyDoes(t *testing.T) {
	check(t, []row{
		{linuxInstall, "TOOL_DIRS=", `TOOL_DIRS="` + strings.Join(runner.LinuxToolDirs(), " ") + `"`},
		// `service` is where apply reloads sshd from under sysvinit, so it is looked for as rc-service is, and not on the PATH.
		{linuxInstall, "in_tool_dirs service", `in_tool_dirs service || die "service is not installed, and apply reloads sshd with it under sysvinit"`},
	})
}

func TestScriptsNameTheFilesOfASysvinitHostAlike(t *testing.T) {
	const initDest, cronDest, cronPaused = "/etc/init.d/tlmaccess-syncd", "/etc/cron.d/tilism-access", "/etc/cron.d/.tilism-access.paused"
	rows := []row{
		{linuxInstall, "INIT_RELEASE=", "INIT_RELEASE=" + path.Base(sysv)},
		{linuxInstall, "CRON_RELEASE=", "CRON_RELEASE=" + path.Base(cron)},
	}
	for _, file := range []string{linuxInstall, linuxUninstall} {
		rows = append(rows, row{file, "INIT_DEST=", "INIT_DEST=" + initDest}, row{file, "CRON_DEST=", "CRON_DEST=" + cronDest},
			row{file, "CRON_PAUSED=", "CRON_PAUSED=" + cronPaused})
	}
	check(t, rows)
}

// install.sh runs apply once on a host under sysvinit, where no unit bounds it, and gives it the time that the apply unit
// has, so that a run that hangs fails the install and does not hold it.
func TestSysvinitInstallBoundsItsFirstRunByTheUnitsTimeout(t *testing.T) {
	check(t, []row{
		{linuxInstall, "RUN_TIMEOUT=", "RUN_TIMEOUT=" + strconv.Itoa(int(cmd.RunTimeout/time.Second))},
		{linuxInstall, `timeout "$RUN_TIMEOUT"`, `timeout "$RUN_TIMEOUT" "$APPLY_DEST" run || die "tlmaccess-apply run failed; its output is above, ` +
			`and cron's runs log to syslog under the tag tlmaccess-apply"`},
	})
}

func TestUninstallReadsTheCAsAnswerByItsExitCode(t *testing.T) {
	check(t, []row{
		{linuxUninstall, "CA_NOT_INSTALLED=", "CA_NOT_INSTALLED=" + strconv.Itoa(cahost.ExitNotInstalled)},
	})
}

// uninstall.sh stops at tilism's drop-in as +PRE_DEINSTALL does, with the same note.
func TestUninstallRefusesWhileTilismIsLinkedIntoSSHDWithTheNoteOfFreeBSD(t *testing.T) {
	profile, err := platform.DecodeProfile(linux.OS(func(string) bool { return false }).Variants[0].Profile)
	if err != nil {
		t.Fatal(err)
	}
	check(t, []row{
		{linuxUninstall, "DROPIN=", "DROPIN=" + profile.DropIn},
		{linuxUninstall, "[ -L", `if [ -L "$DROPIN" ]; then`},
		{linuxUninstall, "tilism host remove", rollbackNote},
	})
}
