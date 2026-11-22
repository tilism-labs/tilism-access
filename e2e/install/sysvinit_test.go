//go:build unix

package install

import (
	"cmp"
	"context"
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/e2e/lab"
	"github.com/tilism-labs/tilism-access/internal/citier"
)

const (
	initScript  = "/etc/init.d/tlmaccess-syncd"
	cronFile    = "/etc/cron.d/tilism-access"
	initRelease = "tlmaccess-syncd.sysvinit"
	cronRelease = "tilism-access.cron"
	releaseDir  = "/opt/release"

	imageSysvinit = "install-sysvinit"
	imageNoInit   = "install-no-init"

	cronSeen  = "CMD (/usr/sbin/tlmaccess-apply run"
	waitLimit = 3 * time.Minute
)

//go:embed images
var imageFiles embed.FS

const presentScript = `for p in "$@"; do if [ -e "$p" ] || [ -L "$p" ]; then echo "$p"; fi; done
getent passwd tilism-access
ls -d /usr/sbin/.tlmaccess-install.* /etc/rc?.d/*tlmaccess-syncd 2>/dev/null
true`

const caTraceScript = `for p in "$@"; do if [ -e "$p" ] || [ -L "$p" ]; then echo "$p"; fi; done
getent passwd tlmaccess-ca
ps -C tlmaccess-ca -o pid=
true`

var caTraces = []string{"/etc/tlmaccess-ca", "/etc/init.d/tlmaccess-ca", "/etc/cron.d/tlmaccess-ca"}

const initState = `exec 2>&1
echo "PID 1: $(tr '\0' ' ' </proc/1/cmdline)"
runlevel
ps -ef
ls -l /etc/rc2.d /etc/rcS.d
grep -v '^#' /etc/inittab
grep -rIh . /var/log | tail -n 30
true`

const syncState = `exec 2>&1
ps -ef
echo "pidfile: $(cat /run/tlmaccess-syncd.pid)"
grep -rIh . /var/log | tail -n 30
start-stop-daemon --status --pidfile /run/tlmaccess-syncd.pid --exec /usr/sbin/tlmaccess-syncd; echo "status exit $?"
readlink /proc/$(cat /run/tlmaccess-syncd.pid)/exe; echo "readlink exit $?"
echo "by hand:"
timeout 5 setpriv --reuid tilism-access --regid tilism-access --clear-groups /usr/sbin/tlmaccess-syncd -base /var/lib/tilism-access
echo "exit $?"
true`

const syncIDsScript = `pid=$(ps -o pid= -C tlmaccess-syncd | tr -d ' ')
echo "$pid"
grep -E '^(Uid|Gid|Groups):' "/proc/$pid/status"
id -u tilism-access
id -g tilism-access`

const snapshotScript = `set -eu
for p in "$@"; do
	stat -c '%n %F %U:%G %a %i' "$p"
	if [ -f "$p" ]; then sha256sum "$p"; fi
done
find /etc/rc?.d -name '*tlmaccess-syncd' -printf '%p %y %l %i\n' | sort`

const treeScript = `set -eu
find "$@" -exec stat -c '%n %F %U:%G %a %i' {} +
find "$@" -type f -exec sha256sum {} +`

func TestT1InstallWithoutSystemd(t *testing.T) {
	citier.Require(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fx, err := testrelease.OpenFixture(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	buildContext, err := fs.Sub(imageFiles, "images")
	if err != nil {
		t.Fatal(err)
	}
	l, err := lab.New(buildContext)
	if err != nil {
		t.Fatal(err)
	}
	if err := sweep(t, l); err != nil {
		t.Fatal(err)
	}
	s := &sysvSuite{lab: l, v1: fx.V1}
	s.host = s.start(t, imageSysvinit, "sysvinit.Dockerfile")

	rows := []struct {
		name string
		run  func(*testing.T)
	}{
		{"a host whose PID 1 is not its init is refused with nothing installed", s.refusesWhereNoInitRuns},
		{"a file whose hash is not the signed one is never installed", s.refusesAFileWithAnotherHash},
		{"a host that apply or the logs would fail on is refused with nothing installed", s.refusesAHostWhereApplyOrLoggingFails},
		{"sync runs as its own account and cron runs apply", s.installsUnderSysvinit},
		{"a second run changes nothing", s.changesNothingOnASecondRun},
		{"an install that cannot wait out a run of apply puts cron's file back", s.putsCronBackWhenAnApplyRunOutlastsTheWait},
		{"uninstall removes cron's file and the init script and keeps state", s.uninstallKeepsState},
		{"uninstall keeps the CA binary while a CA is installed", s.uninstallKeepsTheCABinaryWhileACAIsInstalled},
		{"uninstall asks the CA's own rule first and falls back only where the binary cannot answer", s.uninstallFallsBackOnlyWhereTheBinaryCannotAnswer},
	}
	for _, r := range rows {
		if !t.Run(r.name, r.run) {
			t.Fatalf("stopping after %q, because the rows after it need what it checks", r.name)
		}
	}
}

func sweep(t *testing.T, l *lab.Lab) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), cmdTimeout)
	defer cancel()
	return l.Sweep(ctx)
}

type sysvSuite struct {
	lab  *lab.Lab
	v1   string
	host *sysvHost
}

type sysvHost struct {
	t     *testing.T
	c     *lab.Container
	state string
}

func (s *sysvSuite) start(t *testing.T, service, dockerfile string) *sysvHost {
	t.Helper()
	tag, err := s.lab.Image(service, dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.lab.Start(t.Context(), s.lab.Name(t.Name()+"-"+service), tag, lab.Sysvinit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), cmdTimeout)
		defer cancel()
		if err := c.Remove(ctx); err != nil {
			t.Errorf("remove %s: %v", c.Name, err)
		}
	})
	h := &sysvHost{t: t, c: c}
	if service == imageSysvinit {
		h.waitFor("syslogd and cron are running", "sh", "-c", "ps -C syslogd >/dev/null && ps -C cron >/dev/null")
	}
	h.putRelease(releaseDir, s.v1)
	return h
}

// at is the host as seen from the row t, since a failure must end the goroutine of the test that found it.
func (h *sysvHost) at(t *testing.T) *sysvHost { return &sysvHost{t: t, c: h.c, state: h.state} }

func (h *sysvHost) exec(argv ...string) lab.Result {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.t.Context(), cmdTimeout)
	defer cancel()
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: argv})
	if err != nil {
		h.t.Fatalf("%s: %v", strings.Join(argv, " "), err)
	}
	return res
}

func (h *sysvHost) must(argv ...string) string {
	h.t.Helper()
	res := h.exec(argv...)
	if res.Exit != 0 {
		h.t.Fatalf("%s exited %d:\n%s", strings.Join(argv, " "), res.Exit, res.Combined())
	}
	return string(res.Stdout)
}

func (h *sysvHost) waitFor(what string, argv ...string) {
	h.t.Helper()
	deadline := time.Now().Add(waitLimit)
	for h.exec(argv...).Exit != 0 {
		if time.Now().After(deadline) {
			h.t.Fatalf("%s did not come true in %s.\nthe console:\n%s\nthe host:\n%s", what, waitLimit, h.logs(), h.stateReport())
		}
		time.Sleep(time.Second)
	}
}

func (h *sysvHost) stateReport() string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(h.t.Context()), cmdTimeout)
	defer cancel()
	res, err := h.c.Exec(ctx, lab.Cmd{Argv: []string{"sh", "-c", cmp.Or(h.state, initState)}})
	if err != nil {
		return "the state of " + h.c.Name + " could not be read: " + err.Error()
	}
	return res.Combined()
}

func (h *sysvHost) logs() string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(h.t.Context()), cmdTimeout)
	defer cancel()
	return h.c.Logs(ctx)
}

func (h *sysvHost) putRelease(dir, src string) {
	h.t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		h.t.Fatal(err)
	}
	var files []lab.File
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			h.t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(src, e.Name())) //nolint:gosec // G304: a file of the fixture that this test opened
		if err != nil {
			h.t.Fatal(err)
		}
		files = append(files, lab.File{Path: dir + "/" + e.Name(), Data: body, Mode: int64(info.Mode().Perm())})
	}
	h.must("mkdir", "-m", "0755", dir)
	ctx, cancel := context.WithTimeout(h.t.Context(), cmdTimeout)
	defer cancel()
	if err := h.c.Put(ctx, files...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *sysvHost) requireNothingInstalled() {
	h.t.Helper()
	args := []string{"sh", "-c", presentScript, "sh", etcDir, baseDir, applyBin, syncBin, caBin, initScript, cronFile, "/etc/cron.d/.tilism-access.paused"}
	if left := strings.TrimSpace(h.must(args...)); left != "" {
		h.t.Errorf("install.sh left:\n%s", left)
	}
}

func (h *sysvHost) requireRefused(dir, want string) {
	h.t.Helper()
	res := h.exec(dir + "/install.sh")
	if res.Exit == 0 {
		h.t.Fatalf("install.sh did not refuse:\n%s", res.Combined())
	}
	if !strings.Contains(res.Combined(), want) {
		h.t.Fatalf("install.sh refused, but not for the reason under test (want %q in):\n%s", want, res.Combined())
	}
}

func (h *sysvHost) requireSyncRunsAsItsAccount() {
	h.t.Helper()
	out := strings.Split(strings.TrimSpace(h.must("sh", "-c", syncIDsScript)), "\n")
	if len(out) != 6 {
		h.t.Fatalf("the ids of tlmaccess-syncd are %q, want pid, Uid, Gid, Groups, uid and gid", out)
	}
	uid, gid := out[4], out[5]
	for _, row := range []struct {
		line string
		want string
	}{{out[1], uid}, {out[2], gid}} {
		fields := strings.Fields(row.line)
		if len(fields) != 5 || slices.ContainsFunc(fields[1:], func(f string) bool { return f != row.want }) {
			h.t.Errorf("tlmaccess-syncd has %q, want only %s", row.line, row.want)
		}
	}
	if groups := strings.Fields(out[3]); slices.ContainsFunc(groups[1:], func(g string) bool { return g != gid }) {
		h.t.Errorf("tlmaccess-syncd has %q, want no group but %s", out[3], gid)
	}
}

func (h *sysvHost) snapshot() string {
	h.t.Helper()
	paths := slices.Concat(layoutDirs, readmes, []string{recordFor, applyBin, syncBin, caBin, initScript, cronFile})
	return h.must(slices.Concat([]string{"sh", "-c", snapshotScript, "sh"}, paths)...)
}

// refusesWhereNoInitRuns starts a container whose PID 1 is not an init, though /sbin/init, cron and start-stop-daemon
// are there, so only the check of what runs as PID 1 can refuse it.
func (s *sysvSuite) refusesWhereNoInitRuns(t *testing.T) {
	h := s.start(t, imageNoInit, "no-init.Dockerfile")
	h.requireRefused(releaseDir, "PID 1 is not the sysvinit of /sbin/init")
	h.requireNothingInstalled()
}

func (s *sysvSuite) refusesAHostWhereApplyOrLoggingFails(t *testing.T) {
	rows := []struct{ name, want, change, mend string }{
		{"apply takes it for OpenRC", "rc-service is installed", "touch /usr/sbin/rc-service && chmod 755 /usr/sbin/rc-service", "rm -f /usr/sbin/rc-service"},
		{"apply takes it for OpenRC from /usr/local/sbin", "rc-service is installed", "touch /usr/local/sbin/rc-service && chmod 755 /usr/local/sbin/rc-service", "rm -f /usr/local/sbin/rc-service"},
		{"no service to reload sshd with", "service is not installed", "mv /usr/sbin/service /usr/sbin/service.away", "mv /usr/sbin/service.away /usr/sbin/service"},
		{"no init script of sshd", "/etc/init.d/ssh is missing", "mv /etc/init.d/ssh /etc/init.d/ssh.away", "mv /etc/init.d/ssh.away /etc/init.d/ssh"},
		{"no syslog", "no syslog is running", "rm -f /dev/log", "/etc/init.d/busybox-syslogd stop"},
	}
	for _, r := range rows {
		ok := t.Run(r.name, func(t *testing.T) {
			h := s.host.at(t)
			h.must("sh", "-c", r.change)
			defer h.must("sh", "-c", r.mend)
			h.requireRefused(releaseDir, r.want)
			h.requireNothingInstalled()
		})
		if !ok {
			t.Fatalf("stopping after %q, because the cases after it need a host with nothing installed", r.name)
		}
	}
	// The init script's stop does not wait for syslogd to exit, so a start right after it can find the old daemon alive
	// and start nothing. Each poll starts syslogd again while none runs, which is a no-op once one does.
	s.host.at(t).waitFor("the syslog socket is back", "sh", "-c", "ps -C syslogd >/dev/null || /etc/init.d/busybox-syslogd start; test -S /dev/log")
}

func (s *sysvSuite) refusesAFileWithAnotherHash(t *testing.T) {
	h := s.host.at(t)
	for _, name := range []string{cronRelease, initRelease, caRelease} {
		dir := releaseDir + "-" + name
		h.must("cp", "-a", releaseDir, dir)
		h.must("sh", "-c", `printf '#' >>"$1"`, "sh", dir+"/"+name)
		h.requireRefused(dir, name+" is not the file that SHA256SUMS lists")
		h.requireNothingInstalled()
	}
}

func (s *sysvSuite) installsUnderSysvinit(t *testing.T) {
	h := s.host.at(t)
	if res := h.exec(releaseDir + "/install.sh"); res.Exit != 0 {
		t.Fatalf("install.sh exited %d:\n%s\nthe host:\n%s", res.Exit, res.Combined(), h.exec("sh", "-c", syncState).Combined())
	}

	h.requireSyncRunsAsItsAccount()
	if got := h.exec(initScript, "status"); got.Exit != 0 {
		t.Errorf("the init script says that sync is not running:\n%s", got.Combined())
	}
	if got := h.must("sh", "-c", "ls /etc/rc2.d | grep -c 'tlmaccess-syncd$'"); strings.TrimSpace(got) != "1" {
		t.Errorf("runlevel 2 has %s links for sync, want 1", strings.TrimSpace(got))
	}
	for dest, release := range map[string]string{cronFile: cronRelease, initScript: initRelease} {
		if got, want := h.must("cat", dest), readFile(t, filepath.Join(s.v1, release)); got != want {
			t.Errorf("%s is not the release's %s", dest, release)
		}
	}
	for path, want := range map[string]string{cronFile: "root:root 644", initScript: "root:root 755", applyBin: "root:root 755", syncBin: "root:root 755", caBin: "root:root 755"} {
		if got := strings.TrimSpace(h.must("stat", "-c", "%U:%G %a", path)); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
	h.waitFor("cron has run apply from the file", "grep", "-rqF", cronSeen, "/var/log")
	if left := strings.TrimSpace(h.must(slices.Concat([]string{"sh", "-c", caTraceScript, "sh"}, caTraces)...)); left != "" {
		t.Errorf("install.sh set up a CA beside the binary that it placed:\n%s", left)
	}
}

func (s *sysvSuite) changesNothingOnASecondRun(t *testing.T) {
	h := s.host.at(t)
	before := h.snapshot()
	h.must(releaseDir + "/install.sh")
	if after := h.snapshot(); after != before {
		t.Errorf("a second install changed what it owns:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if got := h.exec(initScript, "status"); got.Exit != 0 {
		t.Errorf("sync is not running after the second run:\n%s", got.Combined())
	}
}

func (s *sysvSuite) putsCronBackWhenAnApplyRunOutlastsTheWait(t *testing.T) {
	h := s.host.at(t)
	before := h.snapshot()
	h.must("sh", "-c", `cp /bin/sleep /tmp/tlmaccess-apply && /tmp/tlmaccess-apply 300 </dev/null >/dev/null 2>&1 &`)
	defer h.must("pkill", "-f", "/tmp/tlmaccess-apply")
	h.requireRefused(releaseDir, "tlmaccess-apply is still running after 30 seconds")
	if after := h.snapshot(); after != before {
		t.Errorf("the refused install changed what it owns:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if res := h.exec("test", "-e", "/etc/cron.d/.tilism-access.paused"); res.Exit == 0 {
		t.Error("cron's file is still paused")
	}
	if got := h.exec(initScript, "status"); got.Exit != 0 {
		t.Errorf("sync is not running after the refused install:\n%s", got.Combined())
	}
}

func (s *sysvSuite) uninstallKeepsState(t *testing.T) {
	h := s.host.at(t)
	kept := []string{etcDir, baseDir + "/state"}
	before := h.must(slices.Concat([]string{"sh", "-c", treeScript, "sh"}, kept)...)
	h.must(releaseDir + "/uninstall.sh")

	for _, path := range []string{cronFile, initScript, applyBin, syncBin, caBin} {
		if res := h.exec("sh", "-c", `[ -e "$1" ] || [ -L "$1" ]`, "sh", path); res.Exit == 0 {
			t.Errorf("%s is still there", path)
		}
	}
	if links := strings.TrimSpace(h.must("sh", "-c", "ls /etc/rc?.d/*tlmaccess-syncd 2>/dev/null; true")); links != "" {
		t.Errorf("the links that start sync are still there:\n%s", links)
	}
	if res := h.exec("ps", "-C", "tlmaccess-syncd"); res.Exit == 0 {
		t.Errorf("sync is still running:\n%s", res.Combined())
	}
	if after := h.must(slices.Concat([]string{"sh", "-c", treeScript, "sh"}, kept)...); after != before {
		t.Errorf("uninstall changed what it keeps:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	h.must("getent", "passwd", account)
}

func (s *sysvSuite) uninstallKeepsTheCABinaryWhileACAIsInstalled(t *testing.T) {
	h := s.host.at(t)
	h.must("cp", releaseDir+"/"+caRelease, caBin)
	const unit = "/etc/systemd/system/tlmaccess-ca.service"
	marks := []struct {
		name       string
		set, unset []string
	}{
		{"its config", []string{"sh", "-c", "mkdir /etc/tlmaccess-ca && : >/etc/tlmaccess-ca/ca.json"}, []string{"rm", "-r", "/etc/tlmaccess-ca"}},
		{"its account", []string{"useradd", "--system", "--no-create-home", "tlmaccess-ca"}, []string{"userdel", "tlmaccess-ca"}},
		{"its unit", []string{"sh", "-c", "mkdir -p /etc/systemd/system && : >" + unit}, []string{"rm", unit}},
		{"its state directory", []string{"mkdir", "/var/lib/tlmaccess-ca"}, []string{"rmdir", "/var/lib/tlmaccess-ca"}},
	}
	for _, m := range marks {
		h.must(m.set...)
		res := h.exec(releaseDir + "/uninstall.sh")
		if res.Exit != 0 || !strings.Contains(res.Combined(), "a CA is installed") {
			t.Errorf("with %s there, uninstall.sh exited %d and did not say that it kept the binary:\n%s", m.name, res.Exit, res.Combined())
		}
		h.must("test", "-x", caBin)
		h.must(m.unset...)
	}
	h.must(releaseDir + "/uninstall.sh")
	if res := h.exec("test", "-e", caBin); res.Exit == 0 {
		t.Errorf("%s is still there after uninstall.sh with no CA installed", caBin)
	}
}

func (s *sysvSuite) uninstallFallsBackOnlyWhereTheBinaryCannotAnswer(t *testing.T) {
	h := s.host.at(t)
	const (
		notExecutable = "cp " + releaseDir + "/" + caRelease + " " + caBin + " && chmod 644 " + caBin
		exits1        = "printf '#!/bin/sh\\nexit 1\\n' >" + caBin + " && chmod 755 " + caBin
		exits2        = "printf '#!/bin/sh\\nexit 2\\n' >" + caBin + " && chmod 755 " + caBin
		configDir     = "mkdir /etc/tlmaccess-ca"
		account       = "useradd --system --no-create-home tlmaccess-ca"
	)
	rows := []struct {
		name         string
		binary, mark string
		kept         bool
	}{
		{"a binary that is not executable and the config directory", notExecutable, configDir, true},
		{"a binary that is not executable and the account", notExecutable, account, true},
		{"a binary that is not executable and no mark", notExecutable, "", false},
		{"a binary that exits 2 and no mark", exits2, "", false},
		{"a binary that exits 1 and no mark", exits1, "", true},
	}
	for _, r := range rows {
		h.must("sh", "-c", r.binary)
		if r.mark != "" {
			h.must("sh", "-c", r.mark)
		}
		res := h.exec(releaseDir + "/uninstall.sh")
		kept := h.exec("test", "-e", caBin).Exit == 0
		if res.Exit != 0 || kept != r.kept {
			t.Errorf("with %s, uninstall.sh exited %d and kept the binary: %t, want %t:\n%s", r.name, res.Exit, kept, r.kept, res.Combined())
		}
		h.must("sh", "-c", "rm -rf /etc/tlmaccess-ca "+caBin+"; ! getent passwd tlmaccess-ca >/dev/null || userdel tlmaccess-ca")
	}
}
