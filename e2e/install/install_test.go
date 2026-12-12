//go:build unix

// Package install is the install test of the host service on a systemd Debian or Ubuntu host: the release's own install.sh and uninstall.sh run as
// root in a disposable VM. It never runs in a container, because the units need systemd as PID 1.
package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/internal/testrelease"
	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/release"
	"github.com/tilism-labs/tilism-access/packaging"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	account  = "tilism-access"
	etcDir   = "/etc/tilism-access"
	baseDir  = "/var/lib/tilism-access"
	sbinDir  = packaging.LinuxSbin
	unitDir  = "/etc/systemd/system"
	applyBin = sbinDir + "/tlmaccess-apply"
	syncBin  = sbinDir + "/tlmaccess-syncd"
	caBin    = sbinDir + "/tlmaccess-ca"
	syncUnit = "tlmaccess-syncd.service"
	timer    = "tlmaccess-apply.timer"

	etcReadme    = "written by tlmaccess-apply: this server's Tilism Access configuration and owner-signed trust anchor; read by tlmaccess-apply. Change access with Tilism Access on an owner device, not here.\n"
	inboxReadme  = "written by tlmaccess-syncd: fetched bytes, unverified until tlmaccess-apply checks them\n"
	outboxReadme = "written by tlmaccess-apply: reports it signed; read by tlmaccess-syncd\n"

	applyRelease = "tlmaccess-apply-linux-amd64"
	syncRelease  = "tlmaccess-syncd-linux-amd64"
	caRelease    = "tlmaccess-ca-linux-amd64"

	// cmdTimeout bounds each command of a row: install.sh waits 7 s for sync, and apply's first run is blocking.
	cmdTimeout = 3 * time.Minute
)

var (
	layoutDirs = []string{etcDir, baseDir, baseDir + "/state", baseDir + "/etc", baseDir + "/outbox", baseDir + "/inbox", baseDir + "/sync"}
	readmes    = []string{etcDir + "/README", baseDir + "/outbox/README", baseDir + "/inbox/README"}
	recordFor  = baseDir + "/state/readme-inode"
)

func TestE2eVMInstallOnDebian(t *testing.T) {
	citier.Require(t)
	if os.Geteuid() != 0 {
		t.Fatal("this test installs a service, so it runs as root, in a VM")
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		t.Fatal("this test needs systemd as PID 1, which only a VM has")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fx, err := testrelease.OpenFixture(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	s := &suite{fx: fx, v1: copyRelease(t, fx.V1)}

	rows := []struct {
		name string
		run  func(*testing.T)
	}{
		{"a list that release.pub did not sign is refused", s.refusesAListThatReleasePubDidNotSign},
		{"a file whose hash is not the signed one is never installed", s.refusesAFileWithAnotherHash},
		{"a release directory that others can write is refused", s.refusesAWritableReleaseDirectory},
		{"an install path that others can write is refused", s.refusesAWritableInstallPath},
		{"a path that cannot be used is refused before any change", s.refusesAnUnusablePathBeforeAnyChange},
		{"an existing account unlike the sync account is refused", s.refusesAnAccountUnlikeTheSyncAccount},
		{"an account that install made and then refused is removed again", s.removesTheAccountItMadeAndRefuses},
		{"the install is what apply and sync open", s.installsWhatApplyAndSyncOpen},
		{"sync never sees /etc/tilism-access or state", s.hidesTheTrustAnchorFromSync},
		{"the account cannot reach root or apply", s.givesTheAccountNoPower},
		{"a second run changes nothing", s.changesNothingOnASecondRun},
		{"the caller's environment does not reach what install.sh runs", s.keepsTheCallersEnvironmentFromWhatItRuns},
		{"a README that sync planted is replaced", s.replacesAPlantedReadme},
		{"an upgrade checked by its starter installs the new build", s.upgradesAfterTheStartersCheck},
		{"uninstall refuses while Tilism Access's drop-in is linked", s.uninstallRefusesWhileTilismIsLinked},
		{"uninstall keeps state", s.uninstallKeepsState},
	}
	for _, r := range rows {
		if !t.Run(r.name, r.run) {
			t.Fatalf("stopping after %q, because the rows after it need what it checks", r.name)
		}
	}
}

type suite struct {
	fx testrelease.Fixture
	v1 string
}

func (s *suite) refusesAListThatReleasePubDidNotSign(t *testing.T) {
	dir := copyRelease(t, s.fx.V1)
	sig, err := sshsig.Sign(s.fx.Other, release.Namespace, []byte(readFile(t, filepath.Join(dir, release.SumsName))))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, release.SigName), sig, 0o644); err != nil { //nolint:gosec // G306: a release's own file is readable
		t.Fatal(err)
	}
	requireRefused(t, dir, "is not a signature of SHA256SUMS")
	requireNothingInstalled(t, true)
}

func (s *suite) refusesAFileWithAnotherHash(t *testing.T) {
	dir := copyRelease(t, s.fx.V1)
	path := filepath.Join(dir, syncRelease)
	b, err := os.ReadFile(path) //nolint:gosec // G304: a path inside the release copy that this test made
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(path, b, 0o755); err != nil { //nolint:gosec // G306: a binary is run
		t.Fatal(err)
	}
	requireRefused(t, dir, "is not the file that SHA256SUMS lists")
	requireNothingInstalled(t, true)
}

func (s *suite) refusesAWritableReleaseDirectory(t *testing.T) {
	dir := copyRelease(t, s.fx.V1)
	if err := os.Chmod(dir, 0o775); err != nil { //nolint:gosec // G302: the row makes the directory writable by its group, which install.sh must refuse
		t.Fatal(err)
	}
	requireRefused(t, dir, "its group or others can write it")
	requireNothingInstalled(t, true)
}

func (s *suite) refusesAWritableInstallPath(t *testing.T) {
	for _, dir := range []string{sbinDir, filepath.Dir(sbinDir)} {
		s.refusesWhileGroupWritable(t, dir)
	}
}

// refusesWhileGroupWritable gives dir its group's write bit for 1 install.sh run and expects the refusal to name dir and
// its fix, which tells it from a refusal of another directory.
func (s *suite) refusesWhileGroupWritable(t *testing.T, dir string) {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	mode := fi.Mode().Perm()
	if err := os.Chmod(dir, mode|0o020); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(dir, mode); err != nil {
			t.Errorf("the mode of %s was not put back: %v", dir, err)
		}
	}()
	requireRefused(t, s.v1, "chown root:root "+dir+" && chmod go-w "+dir)
	requireNothingInstalled(t, true)
}

func (s *suite) refusesAnUnusablePathBeforeAnyChange(t *testing.T) {
	rows := []struct {
		name, path, want string
		put              func(path string) error
	}{
		{"a link for the spool", baseDir, "is a link", func(path string) error { return os.Symlink(t.TempDir(), path) }},
		{"a directory for a binary", syncBin, "is a link or a directory", func(path string) error { return os.Mkdir(path, 0o750) }},
	}
	for _, row := range rows {
		if err := row.put(row.path); err != nil {
			t.Fatal(err)
		}
		requireRefused(t, s.v1, row.want)
		requireNothingInstalled(t, true, row.path)
		if err := os.Remove(row.path); err != nil {
			t.Fatalf("%s: %v", row.name, err)
		}
	}
}

// refusesAnAccountUnlikeTheSyncAccount expects install.sh to refuse each such account and change nothing else, since it
// never modifies an account that exists.
func (s *suite) refusesAnAccountUnlikeTheSyncAccount(t *testing.T) {
	const other = "tlmx-other"
	common := []string{"--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin"}
	rows := []struct {
		name  string
		setup func(t *testing.T)
		want  string
	}{
		{"a uid of 1500", func(t *testing.T) {
			mustRun(t, "useradd", append([]string{"--uid", "1500", "--user-group", account}, common...)...)
		}, "its uid is 1500"},
		{"a supplementary group", func(t *testing.T) {
			mustRun(t, "useradd", append([]string{"--system", "--user-group", "--groups", "adm", account}, common...)...)
		}, "it is also in the groups"},
		{"a second member of its group", func(t *testing.T) {
			mustRun(t, "useradd", append([]string{"--system", "--user-group", account}, common...)...)
			mustRun(t, "useradd", append([]string{"--system", "--user-group", other}, common...)...)
			mustRun(t, "usermod", "--append", "--groups", account, other)
		}, "lists other members"},
		{"another account with its group as the primary one", func(t *testing.T) {
			mustRun(t, "useradd", append([]string{"--system", "--user-group", account}, common...)...)
			mustRun(t, "useradd", append([]string{"--system", "--gid", account, other}, common...)...)
		}, "have its group as their primary one: " + other},
		{"a login shell", func(t *testing.T) {
			mustRun(t, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/bin/bash", account)
		}, "its shell is /bin/bash"},
	}
	for _, row := range rows {
		// A row that is not refused leaves an install behind, which the rows after it would then fail on for that reason.
		if !t.Run(row.name, func(t *testing.T) {
			defer removeAccounts(t, other, account)
			row.setup(t)
			requireRefused(t, s.v1, row.want)
			requireNothingInstalled(t, false)
		}) {
			t.FailNow()
		}
	}
	requireNothingInstalled(t, true)
}

func (s *suite) removesTheAccountItMadeAndRefuses(t *testing.T) {
	const loginDefs = "/etc/login.defs"
	fi, err := os.Stat(loginDefs)
	if err != nil {
		t.Fatal(err)
	}
	orig := readFile(t, loginDefs)
	defer func() {
		if err := os.WriteFile(loginDefs, []byte(orig), fi.Mode().Perm()); err != nil {
			t.Errorf("%s was not put back: %v", loginDefs, err)
		}
	}()
	if err := os.WriteFile(loginDefs, []byte(orig+"\nSYS_UID_MIN 1500\nSYS_UID_MAX 1600\n"), fi.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	requireRefused(t, s.v1, "its uid is 1600, and a system account's is from 1 to 999. This run made it and removed it again")
	requireNothingInstalled(t, true)
}

func (s *suite) installsWhatApplyAndSyncOpen(t *testing.T) {
	mustRun(t, filepath.Join(s.v1, "install.sh"))

	l := syncLayout(t)
	sp, err := spool.Open(baseDir, l)
	if err != nil {
		t.Fatalf("apply's spool.Open refuses the installed spool: %v", err)
	}
	sp.Close()
	// OpenSync checks the layout before it takes the lock, so a running sync (which holds the lock) is a pass.
	switch ss, err := spool.OpenSync(baseDir, l); {
	case err == nil:
		ss.Close()
	case !errors.Is(err, spool.ErrSyncRunning):
		t.Fatalf("sync's spool.OpenSync refuses the installed spool: %v", err)
	}

	requireOwnerMode(t, etcDir, 0, 0, fs.ModeDir|0o755)
	requireOwnerMode(t, baseDir+"/etc", 0, 0, fs.ModeDir|0o755)
	// An unenrolled sync has no sync.json yet, and it waits for one without a complaint about the layout.
	journal := mustRun(t, "journalctl", "--unit", syncUnit, "--no-pager", "--output", "cat")
	if strings.Contains(journal, "not as installed") {
		t.Errorf("sync complains about the spool layout:\n%s", journal)
	}
	for path, text := range map[string]string{readmes[0]: etcReadme, readmes[1]: outboxReadme, readmes[2]: inboxReadme} {
		requireReadme(t, path, text)
	}
	requireRecordsInboxReadme(t)
	entries, err := fs.ReadDir(packaging.Units(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		want, err := fs.ReadFile(packaging.Units(), e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, filepath.Join(unitDir, e.Name())); got != string(want) {
			t.Errorf("the installed %s is not the binary's unit", e.Name())
		}
	}
	// The CA is placed with its unit, and nothing enables it or makes its account: apply does that at enrol, and enables the
	// unit only while the applied document names the pair.
	if sha256Of(t, caBin) != sha256Of(t, filepath.Join(s.v1, caRelease)) {
		t.Errorf("%s is not the release's %s", caBin, caRelease)
	}
	requireOwnerMode(t, caBin, 0, 0, 0o755)
	if found, err := filepath.Glob(unitDir + "/*.wants/tlmaccess-ca*"); err != nil || len(found) != 0 {
		t.Errorf("the CA's unit is enabled by %v (%v)", found, err)
	}
	if _, err := user.Lookup("tlmaccess-ca"); err == nil {
		t.Error("install.sh made the CA's account")
	}
	requireSyncUp(t)
}

// hidesTheTrustAnchorFromSync looks at sync's own mount namespace: install.sh makes the 2 paths before it starts sync,
// because the unit's InaccessiblePaths= skips a missing path for good.
func (s *suite) hidesTheTrustAnchorFromSync(t *testing.T) {
	pid := strings.TrimSpace(mustRun(t, "systemctl", "show", "--property=MainPID", "--value", syncUnit))
	if pid == "" || pid == "0" {
		t.Fatalf("%s has no main process", syncUnit)
	}
	for _, path := range []string{etcDir, baseDir + "/state"} {
		if mode := strings.TrimSpace(mustRun(t, "nsenter", "--target", pid, "--mount", "stat", "--format=%a", path)); mode != "0" {
			t.Errorf("in sync's mount namespace %s has mode %s, want 0 (inaccessible)", path, mode)
		}
	}
}

// givesTheAccountNoPower expects each command that would reach root or apply to fail as the sync account. The first
// command is the control: if it fails, the others prove nothing.
func (s *suite) givesTheAccountNoPower(t *testing.T) {
	if out := strings.TrimSpace(mustRun(t, "setpriv", "--reuid", account, "--regid", account, "--init-groups", "id", "--user", "--name")); out != account {
		t.Fatalf("setpriv ran as %q, want %s", out, account)
	}
	for _, argv := range [][]string{
		{"sudo", "-n", "true"},
		{"systemctl", "--no-ask-password", "stop", timer},
		{"systemctl", "--no-ask-password", "mask", "tlmaccess-apply.service"},
		{"sh", "-c", ": >> " + filepath.Join(unitDir, "tlmaccess-apply.service")},
	} {
		args := append([]string{"--reuid", account, "--regid", account, "--init-groups"}, argv...)
		if out, err := run(t, "setpriv", args...); err == nil {
			t.Errorf("the sync account ran %v and it worked: %s", argv, out)
		}
	}
	if got := strings.TrimSpace(mustRun(t, "systemctl", "is-active", timer)); got != "active" {
		t.Errorf("%s is %s after the account tried to stop it, want active", timer, got)
	}
	if got := strings.TrimSpace(mustRun(t, "id", "-Gn", account)); got != account {
		t.Errorf("the account is in the groups %q, want only %s", got, account)
	}
	entry := strings.Split(strings.TrimSpace(mustRun(t, "getent", "passwd", account)), ":")
	if len(entry) != 7 || entry[5] != "/nonexistent" || (entry[6] != "/usr/sbin/nologin" && entry[6] != "/sbin/nologin") {
		t.Errorf("the account's home and shell are %v, want /nonexistent and nologin", entry)
	}
}

func (s *suite) changesNothingOnASecondRun(t *testing.T) {
	before := snapshotPaths(t, installedPaths(t))
	mustRun(t, filepath.Join(s.v1, "install.sh"))
	requireSameSnapshot(t, before, snapshotPaths(t, installedPaths(t)))
	requireSyncUp(t)
}

func (s *suite) keepsTheCallersEnvironmentFromWhatItRuns(t *testing.T) {
	env := s.environmentOfInstall(t, "SYSTEMD_LOG_LEVEL=debug", "LD_LIBRARY_PATH=/nonexistent")
	for _, leaked := range []string{"SYSTEMD_LOG_LEVEL=debug", "LD_LIBRARY_PATH=/nonexistent", "TLMACCESS_ENV_CLEAN=1"} {
		if slices.Contains(env, leaked) {
			t.Errorf("the environment of what install.sh runs holds %s", leaked)
		}
	}
	if want := "PATH=/usr/sbin:/usr/bin:/sbin:/bin"; !slices.Contains(env, want) {
		t.Errorf("the environment of what install.sh runs is %q, and it lacks %s", env, want)
	}

	env = s.environmentOfInstall(t, "TLMACCESS_ENV_CLEAN=1", "LC_ALL=de_DE.UTF-8", "TMPDIR=/nonexistent")
	for _, leaked := range []string{"LC_ALL=de_DE.UTF-8", "TMPDIR=/nonexistent", "TLMACCESS_ENV_CLEAN=1"} {
		if slices.Contains(env, leaked) {
			t.Errorf("with the marker set, the environment of what install.sh runs holds %s", leaked)
		}
	}
	if !slices.Contains(env, "LC_ALL=C") {
		t.Errorf("with the marker set, the environment of what install.sh runs has no LC_ALL=C: %q", env)
	}
}

func (s *suite) environmentOfInstall(t *testing.T, callers ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.v1, "install.sh")) //nolint:gosec // G204: a script of the release copy that this test made
	cmd.Env = append(os.Environ(), callers...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var env []string
	for env == nil {
		select {
		case err := <-done:
			t.Fatalf("install.sh ended (%v) before it waited for sync:\n%s", err, out.String())
		case <-time.After(50 * time.Millisecond):
		}
		env = environmentOf(t, "sleep\x007\x00")
	}
	if err := <-done; err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out.String())
	}
	return env
}

// environmentOf is the environment of the process whose command line is cmdline, or nil when there is none. A process
// that ends while it is read is not a match.
func environmentOf(t *testing.T, cmdline string) []string {
	t.Helper()
	procs, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		got, err := os.ReadFile(filepath.Join("/proc", p.Name(), "cmdline"))
		if err != nil || string(got) != cmdline {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", p.Name(), "environ"))
		if err != nil {
			continue
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	}
	return nil
}

// replacesAPlantedReadme plays sync's worst move: leaving a link to /etc/shadow, owned by the sync account, in place of
// the inbox README. The next install replaces the link itself.
func (s *suite) replacesAPlantedReadme(t *testing.T) {
	path := readmes[2]
	shadow := sha256Of(t, "/etc/shadow")
	l := syncLayout(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", path); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(path, l.SyncUID, l.SyncGID); err != nil {
		t.Fatal(err)
	}
	mustRun(t, filepath.Join(s.v1, "install.sh"))
	requireReadme(t, path, inboxReadme)
	requireRecordsInboxReadme(t)
	if sha256Of(t, "/etc/shadow") != shadow {
		t.Error("/etc/shadow changed")
	}
}

// upgradesAfterTheStartersCheck is the upgrade as `tilism host add` makes it: the installed binary checks the new release
// first, then the release's own install.sh runs.
func (s *suite) upgradesAfterTheStartersCheck(t *testing.T) {
	v2 := copyRelease(t, s.fx.V2)
	if sha256Of(t, filepath.Join(s.v1, applyRelease)) == sha256Of(t, filepath.Join(v2, applyRelease)) {
		t.Fatal("the 2 releases carry the same apply, so this row cannot tell an upgrade from a no-op")
	}
	etcBefore := lstat(t, etcDir).Ino
	recordBefore := readFile(t, recordFor)

	mustRun(t, applyBin, "verify-release", v2)
	mustRun(t, filepath.Join(v2, "install.sh"))

	for installed, shipped := range map[string]string{applyBin: applyRelease, syncBin: syncRelease, caBin: caRelease} {
		if sha256Of(t, installed) != sha256Of(t, filepath.Join(v2, shipped)) {
			t.Errorf("%s is not the new release's %s", installed, shipped)
		}
	}
	pid := strings.TrimSpace(mustRun(t, "systemctl", "show", "--property=MainPID", "--value", syncUnit))
	if sha256Of(t, "/proc/"+pid+"/exe") != sha256Of(t, filepath.Join(v2, syncRelease)) {
		t.Errorf("the sync that runs (pid %s) is not the new release's, so the restart did not take", pid)
	}
	if got := lstat(t, etcDir).Ino; got != etcBefore {
		t.Error("/etc/tilism-access was made again")
	}
	if got := readFile(t, recordFor); got != recordBefore {
		t.Errorf("state/readme-inode is %q after the upgrade, was %q", got, recordBefore)
	}
	requireSyncUp(t)
}

func (s *suite) uninstallRefusesWhileTilismIsLinked(t *testing.T) {
	const dropIn = "/etc/ssh/sshd_config.d/10-tlmaccess.conf"
	before := snapshotPaths(t, installedPaths(t))
	if err := os.Symlink(filepath.Join(t.TempDir(), "tilism.conf"), dropIn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Remove(dropIn); err != nil {
			t.Errorf("the link %s was not removed: %v", dropIn, err)
		}
	}()
	out, err := run(t, filepath.Join(copyRelease(t, s.fx.V2), "uninstall.sh"))
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("uninstall.sh did not refuse (%v):\n%s", err, out)
	}
	if !strings.Contains(out, "tilism host remove") {
		t.Errorf("uninstall.sh refused without the note to the operator:\n%s", out)
	}
	requireSameSnapshot(t, before, snapshotPaths(t, installedPaths(t)))
	requireSyncUp(t)
}

func (s *suite) uninstallKeepsState(t *testing.T) {
	kept := []string{etcDir, baseDir + "/state", "/etc/ssh/sshd_config.d"}
	before := snapshotTrees(t, kept)
	mustRun(t, filepath.Join(copyRelease(t, s.fx.V2), "uninstall.sh"))

	if out := strings.TrimSpace(mustRun(t, "systemctl", "list-units", "--all", "--plain", "--no-legend", "tlmaccess-*")); out != "" {
		t.Errorf("units are still loaded:\n%s", out)
	}
	left, err := filepath.Glob(filepath.Join(unitDir, "*", "tlmaccess-*"))
	if err != nil {
		t.Fatal(err)
	}
	direct, err := filepath.Glob(filepath.Join(unitDir, "tlmaccess-*"))
	if err != nil {
		t.Fatal(err)
	}
	if all := slices.Concat(left, direct); len(all) != 0 {
		t.Errorf("unit files are left: %v", all)
	}
	for _, bin := range []string{applyBin, syncBin, caBin} {
		if _, err := os.Lstat(bin); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there (%v)", bin, err)
		}
	}
	requireSameSnapshot(t, before, snapshotTrees(t, kept))
	if _, err := user.Lookup(account); err != nil {
		t.Errorf("the account is gone: %v", err)
	}
}

func run(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // G204: the commands are literals of this test and paths it made
	return string(out), err
}

func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := run(t, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

func requireRefused(t *testing.T, dir, want string) {
	t.Helper()
	out, err := run(t, filepath.Join(dir, "install.sh"))
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("install.sh did not refuse (%v):\n%s", err, out)
	}
	if !strings.Contains(out, want) {
		t.Fatalf("install.sh refused, but not for the reason under test (want %q in):\n%s", want, out)
	}
}

// copyRelease copies the release at src into a new directory that root owns and no one else can write, as the owner's
// tool uploads one.
func copyRelease(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "release")
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o755); err != nil { //nolint:gosec // G302: a release directory is read by other accounts
		t.Fatal(err)
	}
	return dst
}

func removeAccounts(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := user.Lookup(name); err == nil {
			mustRun(t, "userdel", name)
		}
		if _, err := user.LookupGroup(name); err == nil {
			mustRun(t, "groupdel", name)
		}
	}
}

func syncLayout(t *testing.T) spool.Layout {
	t.Helper()
	u, err := user.Lookup(account)
	if err != nil {
		t.Fatal(err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		t.Fatalf("the account has uid %q and gid %q", u.Uid, u.Gid)
	}
	return spool.Layout{RootUID: 0, SyncUID: uid, SyncGID: gid}
}

// requireNothingInstalled fails if install.sh left anything behind. A path that a row put itself is named in put and not
// looked for.
func requireNothingInstalled(t *testing.T, withAccount bool, put ...string) {
	t.Helper()
	if _, err := user.Lookup(account); withAccount && err == nil {
		t.Errorf("the account %s exists", account)
	}
	if _, err := user.LookupGroup(account); withAccount && err == nil {
		t.Errorf("the group %s exists", account)
	}
	for _, p := range []string{etcDir, baseDir, applyBin, syncBin, caBin} {
		if slices.Contains(put, p) {
			continue
		}
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s exists (%v)", p, err)
		}
	}
	for _, pattern := range []string{sbinDir + "/.tlmaccess-install.*", unitDir + "/tlmaccess-*"} {
		if found, err := filepath.Glob(pattern); err != nil || len(found) != 0 {
			t.Errorf("%s matches %v (%v)", pattern, found, err)
		}
	}
}

func requireSyncUp(t *testing.T) {
	t.Helper()
	if got := strings.TrimSpace(mustRun(t, "systemctl", "is-active", syncUnit)); got != "active" {
		t.Errorf("%s is %s, want active", syncUnit, got)
	}
	if got := strings.TrimSpace(mustRun(t, "systemctl", "show", "--property=NRestarts", "--value", syncUnit)); got != "0" {
		t.Errorf("%s has restarted %s times, want 0", syncUnit, got)
	}
}

// requireRecordsInboxReadme fails unless state/readme-inode holds the device and inode of the inbox README as 2 decimal
// numbers, the format that spool's readmeInode reads.
func requireRecordsInboxReadme(t *testing.T) {
	t.Helper()
	st := lstat(t, readmes[2])
	if got, want := strings.TrimSpace(readFile(t, recordFor)), fmt.Sprintf("%d %d", st.Dev, st.Ino); got != want {
		t.Errorf("state/readme-inode holds %q, and the inbox README is %q", got, want)
	}
}

func requireReadme(t *testing.T, path, text string) {
	t.Helper()
	requireOwnerMode(t, path, 0, 0, 0o644)
	if got := readFile(t, path); got != text {
		// Clipped, because a README that is a link to another file reads as that file.
		t.Errorf("%s says %.60q, want %q", path, got, text)
	}
}

func requireOwnerMode(t *testing.T, path string, uid, gid uint32, mode fs.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := lstat(t, path)
	if st.Uid != uid || st.Gid != gid || fi.Mode() != mode {
		t.Errorf("%s is %d:%d %v, want %d:%d %v", path, st.Uid, st.Gid, fi.Mode(), uid, gid, mode)
	}
}

func lstat(t *testing.T, path string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("%s has no unix stat", path)
	}
	return st
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the paths are literals of this test
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sha256Of(t *testing.T, path string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(readFile(t, path)))
	return hex.EncodeToString(sum[:])
}

type entry struct {
	Mode     fs.FileMode
	UID, GID uint32
	Inode    uint64
	SHA256   string
}

func snapshotEntry(t *testing.T, path string) entry {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := lstat(t, path)
	e := entry{Mode: fi.Mode(), UID: st.Uid, GID: st.Gid, Inode: st.Ino}
	if fi.Mode().IsRegular() {
		e.SHA256 = sha256Of(t, path)
	}
	return e
}

func installedPaths(t *testing.T) []string {
	t.Helper()
	paths := slices.Concat(layoutDirs, readmes, []string{recordFor, applyBin, syncBin, caBin})
	units, err := fs.ReadDir(packaging.Units(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		paths = append(paths, filepath.Join(unitDir, u.Name()))
	}
	return paths
}

func snapshotPaths(t *testing.T, paths []string) map[string]entry {
	t.Helper()
	snap := map[string]entry{}
	for _, p := range paths {
		snap[p] = snapshotEntry(t, p)
	}
	return snap
}

func snapshotTrees(t *testing.T, roots []string) map[string]entry {
	t.Helper()
	snap := map[string]entry{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			snap[path] = snapshotEntry(t, path)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

func requireSameSnapshot(t *testing.T, before, after map[string]entry) {
	t.Helper()
	if maps.Equal(before, after) {
		return
	}
	for _, path := range slices.Sorted(maps.Keys(before)) {
		if a, ok := after[path]; !ok {
			t.Errorf("%s is gone", path)
		} else if a != before[path] {
			t.Errorf("%s changed: was %+v, is %+v", path, before[path], a)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(after)) {
		if _, ok := before[path]; !ok {
			t.Errorf("%s is new", path)
		}
	}
	t.FailNow()
}
