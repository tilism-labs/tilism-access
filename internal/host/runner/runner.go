// Package runner is the one place host code finds and runs an OS tool and changes a file outside tilism's own
// directories. Host resolves each listed name once, from fixed system directories, to an absolute path that passes
// rootowned, and refuses an unlisted name and any path a caller gives.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

var (
	// ErrNotAllowed is the refusal of a name that is not on the platform's list, and of a path given in its place.
	ErrNotAllowed = errors.New("runner: program not on the allowlist")
	ErrBadArgv    = errors.New("runner: argument list is not one the program may run with")
	// ErrBadStdin refuses a standard input that the program's pin does not permit, and any standard input for a program
	// with no pin.
	ErrBadStdin     = errors.New("runner: standard input is not one the program may read")
	ErrNotInstalled = errors.New("runner: program not installed")
	ErrUnsafeTool   = errors.New("runner: program can be replaced by someone other than root")
	// ErrUnsafeDir is the same for a directory a file change would be made in, and for a link's target.
	ErrUnsafeDir = errors.New("runner: directory can be replaced by someone other than root")
	// ErrBadPath refuses a path that a file method will not hand to the kernel: a relative or unclean one, or a
	// temporary file prefix with a separator.
	ErrBadPath = errors.New("runner: path is not absolute and clean")
	// ErrOutputTooLong comes with the first bytes (outputCap) of a command that wrote more and otherwise succeeded.
	ErrOutputTooLong = errors.New("runner: command output is longer than the cap")

	errCapturedStream = errors.New("runner: Output and Combined capture the stream the caller gave")
)

const (
	// outputCap bounds what Output and Combined keep, since a command can print what an outsider makes it print. A
	// caller with a bigger need gives Stdout to Run.
	outputCap = 1 << 20
	// waitDelay bounds how long a finished or killed command's output pipes are waited on, since a daemon it started
	// holds them open and the kill reaches only the command.
	waitDelay = time.Second
)

func refusal(name string) error {
	if strings.Contains(name, "/") {
		return fmt.Errorf("%w: %q is a path, and a caller gives the name only", ErrNotAllowed, name)
	}
	return fmt.Errorf("%w: %q", ErrNotAllowed, name)
}

// Cmd is one command, and Name is a listed program name, never a path. The child's environment, working directory and
// credentials are Host's (`LC_ALL=C` and Host's PATH), so a root child inherits nothing from apply. A Stdin is refused
// (ErrBadStdin) unless its pin in stdinPins permits it, and the child reads the bytes the pin judged.
type Cmd struct {
	Ctx    context.Context //nolint:containedctx // a command value is built and used within 1 call
	Name   string
	Args   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Setsid bool
}

type Proc interface {
	Kill() error
	Wait() error
	Release() error
}

// Host runs the tools of one platform. A zero Host changes files and refuses every program.
type Host struct {
	programs    map[string]shape
	dirs        []string
	programDirs map[string][]string

	mu    sync.Mutex
	found map[string]resolved
}

type resolved struct {
	path string
	err  error
}

func New() *Host { return newHost(platformTools()) }

func newHost(t tools) *Host {
	h := &Host{programs: make(map[string]shape, len(t.programs)), dirs: t.dirs, programDirs: t.programDirs, found: map[string]resolved{}}
	for _, p := range t.programs {
		h.programs[p.name] = p.argv
	}
	return h
}

// Path is the absolute path name resolves to, for a caller that reports it. The answer is kept from the first call,
// failure included, so a tool swapped in later is never believed.
func (h *Host) Path(name string) (string, error) {
	if h.programs[name] == nil {
		return "", refusal(name)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.found[name]
	if !ok {
		r.path, r.err = h.resolve(name)
		h.found[name] = r
	}
	return r.path, r.err
}

// resolve takes the first directory whose copy is an executable regular file that rootowned accepts, and a copy that
// fails is skipped, never run. A program with directories of its own (sshd-session) is looked for in those alone.
func (h *Host) resolve(name string) (string, error) {
	unsafe := ""
	dirs := h.dirs
	if own, ok := h.programDirs[name]; ok {
		dirs = own
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		if why := rootowned.Problem(p); why != "" {
			if unsafe == "" {
				unsafe = why
			}
			continue
		}
		return p, nil
	}
	if unsafe != "" {
		return "", fmt.Errorf("%w: %s: %s", ErrUnsafeTool, name, unsafe)
	}
	return "", fmt.Errorf("%w: %s", ErrNotInstalled, name)
}

func (h *Host) command(c Cmd) (*exec.Cmd, error) {
	if h.programs[c.Name] == nil {
		return nil, refusal(c.Name)
	}
	// The shape is judged before the tool is looked for, so that a refusal does not depend on what the host has.
	if err := checkArgv(h.programs[c.Name], c.Name, c.Args, h.Path); err != nil {
		return nil, err
	}
	stdin, err := checkStdin(c.Name, c.Args, c.Stdin)
	if err != nil {
		return nil, err
	}
	path, err := h.Path(c.Name)
	if err != nil {
		return nil, err
	}
	ctx := c.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	e := exec.CommandContext(ctx, path, c.Args...) //nolint:gosec // G204: path is from the allowlist and passed rootowned, and Args is argv, never a shell line
	e.Env = []string{"LC_ALL=C", "PATH=" + strings.Join(h.dirs, ":")}
	e.WaitDelay = waitDelay
	if c.Setsid {
		e.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if stdin != nil {
		e.Stdin = stdin
	}
	if c.Stdout != nil {
		e.Stdout = c.Stdout
	}
	if c.Stderr != nil {
		e.Stderr = c.Stderr
	}
	return e, nil
}

// Combined is exec.Cmd.CombinedOutput, keeping at most outputCap bytes and failing with ErrOutputTooLong beyond that. A
// caller that expects more output gives Run a Stdout to read as it comes.
func (h *Host) Combined(c Cmd) ([]byte, error) { return h.capture(c, true) }

func (h *Host) Output(c Cmd) ([]byte, error) { return h.capture(c, false) }

func (h *Host) capture(c Cmd, both bool) ([]byte, error) {
	if c.Stdout != nil || (both && c.Stderr != nil) {
		return nil, errCapturedStream
	}
	e, err := h.command(c)
	if err != nil {
		return nil, err
	}
	out, errs := capped.New(outputCap), capped.New(outputCap)
	e.Stdout = out
	switch {
	case both:
		e.Stderr = out
	case c.Stderr == nil:
		e.Stderr = errs
	}
	err = e.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.Stderr == nil {
		ee.Stderr = errs.Bytes()
	}
	if err == nil && out.Truncated() {
		err = ErrOutputTooLong
	}
	return out.Bytes(), err
}

func (h *Host) Run(c Cmd) error {
	e, err := h.command(c)
	if err != nil {
		return err
	}
	return e.Run()
}

type osProc struct{ c *exec.Cmd }

func (p osProc) Kill() error    { return p.c.Process.Kill() }
func (p osProc) Wait() error    { return p.c.Wait() }
func (p osProc) Release() error { return p.c.Process.Release() }

func (h *Host) Start(c Cmd) (Proc, error) {
	e, err := h.command(c)
	if err != nil {
		return nil, err
	}
	if err := e.Start(); err != nil {
		return nil, err
	}
	return osProc{e}, nil
}

// CheckPID refuses a pid below 2: 0 reaches the caller's process group, -1 every process root can reach, and 1 is init.
// A pid parsed from untrusted data can be any of them.
func CheckPID(pid int) error {
	if pid < 2 {
		return fmt.Errorf("%w: pid %d", ErrNotAllowed, pid)
	}
	return nil
}

// Kill sends sig to pid after CheckPID, and only when pid runs the file that the listed name resolves to, so a stale
// pid cannot signal another root daemon. A caller takes pid from its own scan of procfs and never from a report or a
// pid file.
func (h *Host) Kill(name string, pid int, sig syscall.Signal) error {
	if err := CheckPID(pid); err != nil {
		return err
	}
	want, err := h.Path(name)
	if err != nil {
		return err
	}
	if err := runsFile(pid, want); err != nil {
		return err
	}
	return syscall.Kill(pid, sig)
}

// RunsProgram is whether pid runs the file that the listed name resolves to, the check Kill makes before it signals. A
// name that does not resolve, and a pid that cannot be read, are false.
func (h *Host) RunsProgram(name string, pid int) bool {
	want, err := h.Path(name)
	return err == nil && runsFile(pid, want) == nil
}

// runsFile is nil when pid's executable is the very file at want, compared as files and not path text, since a path
// says nothing across mount namespaces and want may hold a link. An unreadable want or pid fails closed.
func runsFile(pid int, want string) error {
	got, err := exeFile(pid)
	if err != nil {
		return fmt.Errorf("%w: pid %d: %w", ErrNotAllowed, pid, err)
	}
	listed, err := os.Stat(want)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotAllowed, err)
	}
	if os.SameFile(got, listed) {
		return nil
	}
	if link, err := exeLink(pid); err == nil && replacedAt(link, want, listed) {
		return nil
	}
	return fmt.Errorf("%w: pid %d does not run %s", ErrNotAllowed, pid, want)
}

const deletedSuffix = " (deleted)"

// replacedAt is whether link, the text of a pid's /proc/<pid>/exe, says the pid runs the file that want named before a
// package upgrade replaced it. It holds only when the text is want with the suffix and nothing else, and want is a
// root-owned regular file today.
func replacedAt(link, want string, listed os.FileInfo) bool {
	name, ok := strings.CutSuffix(link, deletedSuffix)
	return ok && name == want && listed.Mode().IsRegular() && rootowned.Problem(want) == ""
}

// ExitCode is the exit status err carries, if it is one: an *exec.ExitError, or what a fake returns in its place.
func ExitCode(err error) (int, bool) {
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		return ee.ExitCode(), true
	}
	return 0, false
}
