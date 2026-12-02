package runner

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func dir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // G302: the fixture must be traversable by the tools it holds
		t.Fatal(err)
	}
	return d
}

func put(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func progs(ns ...string) []program {
	out := make([]program, len(ns))
	for i, n := range ns {
		out[i] = program{name: n, argv: func([]string, pathFunc) bool { return true }}
	}
	return out
}

func nameList(ps []program) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.name
	}
	return out
}

func TestProgramListsArePinned(t *testing.T) {
	linux, bsd, opn := linuxTools(), freebsdTools(false), freebsdTools(true)
	all := []string{"sshd", "ssh-keygen", "getent", "id", "visudo", "sudo", "tlmaccess-apply"}
	usr := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	for _, c := range []struct {
		name      string
		got, want []string
	}{
		{"linux programs", nameList(linux.programs), append(slices.Clone(all), "useradd", "usermod", "chpasswd", "groupadd", "gpasswd", "adduser",
			"addgroup", "delgroup", "systemctl", "systemd-run", "rc-service", "service", "journalctl", "tlmaccess-ca", "sshd-session")},
		{"linux dirs", linux.dirs, usr},
		{"sshd-session dirs", linux.programDirs["sshd-session"], []string{"/usr/lib/openssh", "/usr/libexec/openssh", "/usr/lib/ssh", "/usr/libexec"}},
		{"freebsd programs", nameList(bsd.programs), append(slices.Clone(all), "pw", "ps", "service", "getfacl")},
		{"freebsd dirs", bsd.dirs, []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"}},
		{"opnsense programs", nameList(opn.programs), append(slices.Clone(all), "pw", "ps", "service", "getfacl", "configctl", "sockstat")},
		{"opnsense dirs", opn.dirs, usr},
		{"opnsense markers", opnsenseMarkers, []string{"/usr/local/opnsense/version", "/usr/local/sbin/opnsense-shell"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, c.got, c.want)
		}
	}
	if runtime.GOOS == "linux" && !slices.Equal(nameList(platformTools().programs), nameList(linux.programs)) {
		t.Errorf("a Linux build lists %q, not Linux's programs", nameList(platformTools().programs))
	}
}

func TestPathRefusesWhatIsNotAListedNameInARootOwnedPlace(t *testing.T) {
	early, late := dir(t), dir(t)
	put(t, filepath.Join(early, "sudo"), "", 0o775)
	put(t, filepath.Join(late, "sudo"), "", 0o755)
	put(t, filepath.Join(late, "id"), "", 0o755)
	put(t, filepath.Join(late, "visudo"), "", 0o775)
	put(t, filepath.Join(late, "rm"), "", 0o755)
	put(t, filepath.Join(late, "sshd"), "", 0o644)
	h := newHost(tools{programs: progs("sudo", "id", "visudo", "getent", "sshd"), dirs: []string{early, late}})
	for _, c := range []struct {
		name string
		want error
		path string
	}{
		{"id", nil, filepath.Join(late, "id")},
		{"sudo", nil, filepath.Join(late, "sudo")},
		{filepath.Join(late, "id"), ErrNotAllowed, ""},
		{"rm", ErrNotAllowed, ""},
		{"", ErrNotAllowed, ""},
		{"getent", ErrNotInstalled, ""},
		{"sshd", ErrNotInstalled, ""},
		{"visudo", ErrUnsafeTool, ""},
	} {
		got, err := h.Path(c.name)
		if !errors.Is(err, c.want) || got != c.path {
			t.Errorf("Path(%q) = %q, %v; want %q, %v", c.name, got, err, c.path, c.want)
		}
	}
}

func TestPathLooksForAProgramWithItsOwnDirectoriesOnlyThere(t *testing.T) {
	common, own := dir(t), dir(t)
	put(t, filepath.Join(common, "sshd-session"), "", 0o755)
	put(t, filepath.Join(own, "sshd-session"), "", 0o755)
	put(t, filepath.Join(own, "id"), "", 0o755)
	h := newHost(tools{programs: progs("sshd-session", "id"), dirs: []string{common}, programDirs: map[string][]string{"sshd-session": {own}}})
	if got, err := h.Path("sshd-session"); err != nil || got != filepath.Join(own, "sshd-session") {
		t.Errorf("Path(sshd-session) = %q, %v; want its own directory's", got, err)
	}
	if _, err := h.Path("id"); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("Path(id) = %v, want ErrNotInstalled, since id is not in the host's directories", err)
	}
}

func TestPathIsResolvedOnceWhetherItFoundTheToolOrNot(t *testing.T) {
	early, late := dir(t), dir(t)
	put(t, filepath.Join(late, "id"), "", 0o755)
	h := newHost(tools{programs: progs("id", "getent"), dirs: []string{early, late}})
	first, _ := h.Path("id")
	_, missing := h.Path("getent")
	put(t, filepath.Join(early, "id"), "", 0o755)
	put(t, filepath.Join(early, "getent"), "", 0o755)
	if again, _ := h.Path("id"); again != first || first != filepath.Join(late, "id") {
		t.Errorf("id resolved to %q, then %q", first, again)
	}
	if _, err := h.Path("getent"); !errors.Is(missing, ErrNotInstalled) || !errors.Is(err, ErrNotInstalled) {
		t.Errorf("getent: %v, then %v; both want ErrNotInstalled", missing, err)
	}
}

// The signal is 0, which checks the pid and delivers nothing, so a regressed guard cannot signal every process the user
// owns.
func TestKillRefusesPidsBelow2(t *testing.T) {
	var h Host
	for _, pid := range []int{-1, 0, 1} {
		if err := CheckPID(pid); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("CheckPID(%d) = %v", pid, err)
		}
		if err := h.Kill("sshd", pid, syscall.Signal(0)); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Kill(%d) = %v", pid, err)
		}
	}
}

// The sleep is started from the system directory because the build container mounts scratch space noexec, and the
// signal is 0, so a regressed guard cannot signal anything real.
func TestKillRefusesAPidThatIsNotRunningTheListedProgram(t *testing.T) {
	h := newHost(tools{programs: progs("sleep", "head"), dirs: []string{"/usr/bin", "/bin"}})
	p, err := h.Start(Cmd{Name: "sleep", Args: []string{"60"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Kill(); _ = p.Wait() })
	op, ok := p.(osProc)
	if !ok {
		t.Fatalf("Start returned a %T", p)
	}
	pid := op.c.Process.Pid
	waitForExec(t, pid)
	for _, c := range []struct {
		name string
		pid  int
		want error
	}{
		{"sleep", pid, nil},
		{"head", pid, ErrNotAllowed},
		{"sleep", math.MaxInt32, ErrNotAllowed},
	} {
		if err := h.Kill(c.name, c.pid, syscall.Signal(0)); !errors.Is(err, c.want) {
			listed, _ := h.Path(c.name)
			t.Errorf("Kill(%q, %d) = %v, want %v; %s", c.name, c.pid, err, c.want, exeEvidence(c.pid, listed))
		}
	}
}

func TestReplacedAtAcceptsOnlyTheListedPathOfARootOwnedRegularFile(t *testing.T) {
	good, loose := dir(t), dir(t)
	if err := os.Chmod(loose, 0o777); err != nil { //nolint:gosec // G302: the fixture is the directory rootowned must refuse
		t.Fatal(err)
	}
	put(t, filepath.Join(good, "sshd-session"), "", 0o755)
	put(t, filepath.Join(loose, "sshd-session"), "", 0o755)
	if err := os.Mkdir(filepath.Join(good, "sshd"), 0o755); err != nil { //nolint:gosec // G301: a test fixture
		t.Fatal(err)
	}
	want := filepath.Join(good, "sshd-session")
	for _, c := range []struct {
		name string
		link string
		want string
		ok   bool
	}{
		{"the listed path, deleted", want + " (deleted)", want, true},
		{"the listed path, not deleted", want, want, false},
		{"another path, deleted", filepath.Join(good, "other") + " (deleted)", want, false},
		{"the listed path in a directory that someone else can write to", filepath.Join(loose, "sshd-session") + " (deleted)", filepath.Join(loose, "sshd-session"), false},
		{"a listed path that is a directory today", filepath.Join(good, "sshd") + " (deleted)", filepath.Join(good, "sshd"), false},
	} {
		listed, err := os.Stat(c.want)
		if err != nil {
			t.Fatal(err)
		}
		if got := replacedAt(c.link, c.want, listed); got != c.ok {
			t.Errorf("%s: replacedAt(%q, %q) = %v, want %v", c.name, c.link, c.want, got, c.ok)
		}
	}
}

// waitForExec returns once pid runs a file other than this test binary, for at most 10s, since /proc/<pid>/exe can
// still name the test binary after Start returns. It reads /proc/self/exe as well, so a broken guard in Kill cannot end
// it early.
func waitForExec(t *testing.T, pid int) {
	t.Helper()
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, err := exeFile(pid)
		if err == nil && !os.SameFile(got, self) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d did not exec within 10s: %v; %s", pid, err, exeEvidence(pid, "/proc/self/exe"))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func exeEvidence(pid int, path string) string {
	proc := "/proc/" + strconv.Itoa(pid) + "/exe"
	link, err := os.Readlink(proc)
	if err != nil {
		link = err.Error()
	}
	return fmt.Sprintf("%s -> %s (%s), %s (%s)", proc, link, fileID(proc), path, fileID(path))
}

func fileID(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return err.Error()
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "no stat"
	}
	return fmt.Sprintf("dev %d ino %d", st.Dev, st.Ino)
}

func TestCommandIsTheResolvedCopyWithTheCallersArgvAndHostsEnvironment(t *testing.T) {
	early, late := dir(t), dir(t)
	put(t, filepath.Join(early, "id"), "", 0o775)
	put(t, filepath.Join(late, "id"), "", 0o755)
	h := newHost(tools{programs: progs("id"), dirs: []string{early, late}})
	e, err := h.command(Cmd{Name: "id", Args: []string{"-u"}})
	if err != nil || e.Path != filepath.Join(late, "id") || !slices.Equal(e.Args, []string{e.Path, "-u"}) {
		t.Fatalf("command = %v, %v", e, err)
	}
	if want := []string{"LC_ALL=C", "PATH=" + early + ":" + late}; !slices.Equal(e.Env, want) {
		t.Errorf("Env = %q, want %q", e.Env, want)
	}
	if e.WaitDelay != waitDelay || e.SysProcAttr != nil {
		t.Errorf("WaitDelay = %v, SysProcAttr = %v", e.WaitDelay, e.SysProcAttr)
	}
	e, err = h.command(Cmd{Name: "id", Setsid: true})
	if err != nil || e.SysProcAttr == nil || !e.SysProcAttr.Setsid {
		t.Errorf("Setsid did not reach the process: %v, %v", e, err)
	}
}

func TestOutputAndCombinedCapWhatTheyKeep(t *testing.T) {
	// A system head, not a script in scratch, which the build container mounts noexec.
	h := newHost(tools{programs: progs("head"), dirs: []string{"/usr/bin", "/bin"}})
	if _, err := h.Path("head"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		call    func(Cmd) ([]byte, error)
		n       string
		stdout  io.Writer
		wantLen int
		want    error
	}{
		{"output at the cap", h.Output, strconv.Itoa(outputCap), nil, outputCap, nil},
		{"output past it", h.Output, strconv.Itoa(outputCap + 1), nil, outputCap, ErrOutputTooLong},
		{"combined past it", h.Combined, strconv.Itoa(outputCap + 1), nil, outputCap, ErrOutputTooLong},
		{"a stream the caller gave", h.Output, "1", io.Discard, 0, errCapturedStream},
	} {
		got, err := c.call(Cmd{Name: "head", Args: []string{"-c", c.n, "/dev/zero"}, Stdout: c.stdout})
		if len(got) != c.wantLen || !errors.Is(err, c.want) {
			t.Errorf("%s: %d bytes, %v; want %d, %v", c.name, len(got), err, c.wantLen, c.want)
		}
	}
}
