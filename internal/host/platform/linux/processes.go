package linux

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

const (
	clockTicks = 100
	maxCmdline = 4 << 10
	// maxEnviron bounds one process's environment. Past it the variable may be missed, and a process then counts as
	// one that carries none.
	maxEnviron  = 256 << 10
	maxCgroup   = 4 << 10
	maxAuthFile = 64 << 10
)

// Processes reads procfs through the host's file system as Select was given it, not the checked one. It must be
// regfile.FS, because ReadAuth opens a path that a session's owner chose and may swap, and only that file system opens
// without waiting on a pipe or following a link at the last name.
func (l *Linux) Processes() platform.Processes { return processes{l.raw} }

type processes struct{ host fs.FS }

// List reads each numbered directory of /proc. A process whose stat or status cannot be read is left out, since it
// cannot be a session's, and one whose cmdline, environ or cgroup cannot be read is kept with them empty.
func (p processes) List(ctx context.Context) ([]platform.Proc, error) {
	ents, err := fs.ReadDir(p.host, "proc")
	if err != nil {
		return nil, fmt.Errorf("processes: %w", err)
	}
	boot := bootTime(p.host)
	var out []platform.Proc
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid < 1 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if pr, ok := p.read(pid, boot); ok {
			out = append(out, pr)
		}
	}
	return out, nil
}

func (p processes) read(pid int, boot time.Time) (platform.Proc, bool) {
	dir := path.Join("proc", strconv.Itoa(pid))
	stat, err1 := readCapped(p.host, dir+"/stat", maxCmdline)
	status, err2 := readCapped(p.host, dir+"/status", 16<<10)
	if err1 != nil || err2 != nil {
		return platform.Proc{}, false
	}
	ppid, ticks := parseStat(stat)
	uid, ok := parseUID(status)
	if !ok {
		return platform.Proc{}, false
	}
	pr := platform.Proc{PID: pid, PPID: ppid, UID: uid}
	if !boot.IsZero() && ticks > 0 {
		pr.Start = boot.Add(time.Duration(ticks/clockTicks) * time.Second)
	}
	cmd, _ := readCapped(p.host, dir+"/cmdline", maxCmdline)
	pr.Cmd = strings.ReplaceAll(strings.TrimRight(string(cmd), "\x00"), "\x00", " ")
	env, _ := readCapped(p.host, dir+"/environ", maxEnviron)
	for _, kv := range bytes.Split(env, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte("SSH_USER_AUTH=")); ok {
			pr.Auth = string(v)
		}
	}
	cgroup, _ := readCapped(p.host, dir+"/cgroup", maxCgroup)
	pr.Cgroup = SystemdCgroup(cgroup)
	return pr, true
}

// ReadAuth reads path through /proc/<pid>/root. The account can change its file between any 2 steps, so it is opened
// once without following a link or waiting on a pipe, and the descriptor is judged. A failure the account can cause on
// its own file is platform.ErrAuthFile, a missing file is fs.ErrNotExist, and any other failure, including a directory
// someone other than root can replace, is the host's.
func (p processes) ReadAuth(ctx context.Context, pid int, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !path.IsAbs(name) || path.Clean(name) != name {
		return nil, fmt.Errorf("auth file %q: not an absolute clean path", name)
	}
	rel := path.Join("proc", strconv.Itoa(pid), "root", name)
	if err := p.checkDir(path.Dir(rel)); err != nil {
		return nil, fmt.Errorf("auth file %q: %w", name, err)
	}
	f, err := regfile.OpenNoFollow(p.host, rel)
	if errors.Is(err, regfile.ErrNoFollow) {
		return nil, fmt.Errorf("auth file %q: %w", name, err)
	}
	if err != nil {
		return nil, authErr(name, err)
	}
	// 1 byte more than the cap, so that a longer file is seen as one and not cut.
	raw, err := regfile.Read(f, name, maxAuthFile+1)
	if err != nil {
		return nil, authErr(name, err)
	}
	if len(raw) > maxAuthFile {
		return nil, fmt.Errorf("auth file %q: longer than %d bytes: %w", name, maxAuthFile, platform.ErrAuthFile)
	}
	return raw, nil
}

// accountCauses are the failures to open or read a file that its holder can cause on its own file, and
// regfile.ErrNotRegular is the same kind. Any other errno is the host's and must not end the account's session.
var accountCauses = []error{
	syscall.ELOOP, syscall.EISDIR, syscall.ENOTDIR, syscall.EACCES, syscall.EPERM, syscall.ENXIO,
	syscall.EWOULDBLOCK, syscall.EAGAIN, regfile.ErrNotRegular,
}

// authErr says whose doing a failure to open or read the account's file is: a missing file is said as one, a failure
// that accountCauses lists is the account's (platform.ErrAuthFile), and any other is the host's and is returned as it is.
func authErr(name string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("auth file %q: %w", name, err)
	case slices.ContainsFunc(accountCauses, func(cause error) bool { return errors.Is(err, cause) }):
		return fmt.Errorf("auth file %q: %w: %w", name, platform.ErrAuthFile, err)
	}
	return fmt.Errorf("auth file %q: %w", name, err)
}

// checkDir is nil when only root can replace the files of others in dir, and an error that is the host's own otherwise.
func (p processes) checkDir(dir string) error {
	fi, err := fs.Stat(p.host, dir)
	switch {
	case err != nil:
		// said by text, so that a missing directory is not read as a missing file, which is the account's
		return fmt.Errorf("%w: %q: %s", errDirUntrusted, dir, err.Error())
	case !fi.IsDir():
		return fmt.Errorf("%w: %q is not a directory", errDirUntrusted, dir)
	}
	if fi.Mode()&fs.ModeSticky != 0 {
		fi = stickyClosed{fi}
	}
	if rootowned.Replaceable(fi) {
		return fmt.Errorf("%w: %q can be replaced by someone other than root", errDirUntrusted, dir)
	}
	return nil
}

var errDirUntrusted = errors.New("the directory is not known to be root's")

// stickyClosed is a sticky directory as one that nobody but its owner writes: another account cannot remove or rename
// the files of an account in it.
type stickyClosed struct{ fs.FileInfo }

func (s stickyClosed) Mode() fs.FileMode { return s.FileInfo.Mode() &^ 0o022 }

func readCapped(host fs.FS, name string, limit int64) ([]byte, error) {
	f, err := host.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

// bootTime is the btime line of /proc/stat, and zero where it cannot be read, which leaves every start unknown.
func bootTime(host fs.FS) time.Time {
	raw, err := readCapped(host, "proc/stat", 1<<20)
	if err != nil {
		return time.Time{}
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// parseStat reads the parent and the start from /proc/<pid>/stat. The command name is in parentheses and may hold
// spaces and parentheses, so the fields are counted from the last one.
func parseStat(stat []byte) (ppid int, start int64) {
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, 0
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 2 {
		return 0, 0
	}
	ppid, _ = strconv.Atoi(f[1])
	if len(f) > 19 {
		start, _ = strconv.ParseInt(f[19], 10, 64)
	}
	return ppid, start
}

// parseUID is the effective uid, the second number of the Uid line of /proc/<pid>/status.
func parseUID(status []byte) (int, bool) {
	for _, l := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(l, "Uid:"); ok {
			if f := strings.Fields(v); len(f) >= 2 {
				uid, err := strconv.Atoi(f[1])
				return uid, err == nil && uid >= 0
			}
		}
	}
	return 0, false
}
