package linux_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
)

const statLine = "4242 (sshd: a) b) S 17 4242 4242 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 5000 12345 100 18446744073709551615"

func process(stat, status, cmdline, environ, cgroup string) fstest.MapFS {
	return fstest.MapFS{
		"proc/stat":         {Data: []byte("cpu 1 2 3\nbtime 1700000000\n")},
		"proc/4242/stat":    {Data: []byte(stat)},
		"proc/4242/status":  {Data: []byte(status)},
		"proc/4242/cmdline": {Data: []byte(cmdline)},
		"proc/4242/environ": {Data: []byte(environ)},
		"proc/4242/cgroup":  {Data: []byte(cgroup)},
	}
}

func TestProcessesListReadsParentOwnerStartArgvAuthAndCgroup(t *testing.T) {
	const scope = "/user.slice/user-1000.slice/session-5.scope"
	h := process(statLine, "Name:\tsshd\nUid:\t1000\t0\t0\t0\n", "sshd:\x00root [priv]\x00", "A=1\x00SSH_USER_AUTH=/tmp/sshauth.X\x00", "0::"+scope+"\n")
	h["proc/self"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("4242")}
	h["proc/4243/stat"] = &fstest.MapFile{Data: []byte(statLine)}
	h["proc/4244/stat"] = &fstest.MapFile{Data: []byte(statLine)}
	h["proc/4244/status"] = &fstest.MapFile{Data: []byte("Uid:\t0\t0\t0\t0\n")}
	got, err := build(t, h).Processes().List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1700000050, 0)
	want := []platform.Proc{
		{PID: 4242, PPID: 17, UID: 0, Cmd: "sshd: root [priv]", Auth: "/tmp/sshauth.X", Cgroup: scope, Start: start},
		{PID: 4244, PPID: 17, UID: 0, Start: start},
	}
	if !slices.Equal(got, want) {
		t.Errorf("List = %+v, want %+v", got, want)
	}
}

func TestSystemdCgroupReadsTheSystemdHierarchy(t *testing.T) {
	const scope = "/user.slice/user-1000.slice/session-5.scope"
	for _, c := range []struct{ name, text, want string }{
		{"the unified line of a v2 host", "0::" + scope + "\n", scope},
		{"the named line of a legacy host, not its `0::/`", "12:cpu,cpuacct:/\n1:name=systemd:" + scope + "\n0::/\n", scope},
		{"no systemd hierarchy", "12:cpu,cpuacct:/\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := linux.SystemdCgroup([]byte(c.text)); got != c.want {
				t.Errorf("SystemdCgroup(%q) = %q, want %q", c.text, got, c.want)
			}
		})
	}
}

func TestProcessesListFailsWhereProcCannotBeListed(t *testing.T) {
	if _, err := build(t, fstest.MapFS{}).Processes().List(t.Context()); err == nil {
		t.Error("List of a host with no /proc succeeded")
	}
}

func TestProcessesReadAuthRefuses(t *testing.T) {
	const (
		sticky                     = fs.ModeSticky | 0o777
		ok, host, account, missing = "ok", "host", "account", "missing"
	)
	for _, c := range []struct {
		name    string
		dirMode fs.FileMode
		trusted bool
		path    string
		openErr error
		want    string
	}{
		{"a regular file in a sticky directory of root's", sticky, true, "/tmp/sshauth.X", nil, ok},
		{"a path that is not clean", sticky, true, "/tmp/../tmp/sshauth.X", nil, host},
		{"a relative path", sticky, true, "tmp/sshauth.X", nil, host},
		{"a link at the last name", sticky, true, "/tmp/sshauth.link", nil, account},
		{"a file over the cap", sticky, true, "/tmp/sshauth.big", nil, account},
		{"a pipe, which is never waited on", sticky, true, "/tmp/sshauth.pipe", nil, account},
		{"a file that is gone", sticky, true, "/tmp/sshauth.gone", nil, missing},
		{"an open that fails with EIO, which no account causes", sticky, true, "/tmp/sshauth.X", syscall.EIO, host},
		{"a directory that another account can write to and is not sticky", 0o777, true, "/tmp/sshauth.X", nil, host},
		{"a directory that root does not own", sticky, false, "/tmp/sshauth.X", nil, host},
	} {
		t.Run(c.name, func(t *testing.T) {
			rootownedtest.Trust(t, map[int]bool{os.Getuid(): c.trusted})
			hostFS := regfile.FS(authTree(t, c.dirMode))
			if c.openErr != nil {
				hostFS = failingOpen{hostFS, c.openErr}
			}
			raw, err := build(t, hostFS).Processes().ReadAuth(t.Context(), 9, c.path)
			got := ok
			switch {
			case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, platform.ErrAuthFile):
				got = missing
			case errors.Is(err, platform.ErrAuthFile):
				got = account
			case err != nil:
				got = host
			}
			if got != c.want || (err == nil && !strings.HasPrefix(string(raw), "publickey ")) {
				t.Errorf("ReadAuth = %d bytes, %v; want the outcome %q", len(raw), err, c.want)
			}
		})
	}
}

func TestProcessesReadAuthReadsThroughThePlatformThatSelectBuilds(t *testing.T) {
	rootownedtest.Trust(t, map[int]bool{os.Getuid(): true})
	root := authTree(t, fs.ModeSticky|0o777)
	must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o750))
	must(t, os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("ID=debian\n"), 0o600))
	underRoot := func(p string) string {
		if strings.Contains(p, "/root/") {
			return p + " is in the root of another process"
		}
		return ""
	}
	sel, err := platform.Select(regfile.FS(root), linux.OS(nil), nil, underRoot)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sel.Platform.Processes().ReadAuth(t.Context(), 9, "/tmp/sshauth.X")
	if err != nil || !strings.HasPrefix(string(raw), "publickey ") {
		t.Errorf("ReadAuth = %q, %v; want the auth file's text", raw, err)
	}
}

type failingOpen struct {
	fs.FS
	err error
}

func (f failingOpen) OpenNoFollow(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: f.err}
}

// A host file system that cannot refuse a link at the last name is a wiring mistake of the host's: the account is never
// blamed for it, which would end its session.
func TestProcessesReadAuthIsTheHostsFailureOnAFileSystemThatFollowsLinks(t *testing.T) {
	rootownedtest.Trust(t, map[int]bool{os.Getuid(): true})
	following := struct{ fs.FS }{regfile.FS(authTree(t, fs.ModeSticky|0o777))}
	_, err := build(t, following).Processes().ReadAuth(t.Context(), 9, "/tmp/sshauth.X")
	if !errors.Is(err, regfile.ErrNoFollow) || errors.Is(err, platform.ErrAuthFile) {
		t.Errorf("ReadAuth = %v, want regfile.ErrNoFollow and not the account's", err)
	}
}

func authTree(t *testing.T, dirMode fs.FileMode) string {
	t.Helper()
	root := t.TempDir()
	tmp := filepath.Join(root, "proc/9/root/tmp")
	must(t, os.MkdirAll(tmp, 0o755)) //nolint:gosec // G301: a test fixture
	must(t, os.Chmod(tmp, dirMode))
	must(t, os.WriteFile(filepath.Join(tmp, "sshauth.X"), []byte("publickey ssh-ed25519 AAAA\n"), 0o600))
	must(t, os.Symlink("sshauth.X", filepath.Join(tmp, "sshauth.link")))
	must(t, os.WriteFile(filepath.Join(tmp, "sshauth.big"), bytes.Repeat([]byte("x"), 64<<10+1), 0o600))
	must(t, syscall.Mkfifo(filepath.Join(tmp, "sshauth.pipe"), 0o600))
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
