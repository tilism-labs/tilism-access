// Package local runs this machine's own tlmaccess-apply through sudo, bounds what it can cost, and hands back both streams
// and the exit code.
//
// The program and its environment are fixed, with no PATH lookup, because a directory that a group other than root can write
// must never choose a program that runs as root.
package local

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/packaging"
)

type Verb string

const (
	Rollback Verb = "rollback"
	Status   Verb = "status"
)

const (
	sudo      = "/usr/bin/sudo"
	applyPath = packaging.LinuxSbin + "/tlmaccess-apply"
	// MaxStdout is how much of a verb's answer is read. Its answers are about 100 bytes, except the report that root's
	// status prints, which is at most 64 KiB.
	MaxStdout = 64 << 10
	MaxStderr = 8 << 10
)

// childEnv is the whole environment of the child: root's directories for any program that sudo or the verb starts, and the C
// locale so that the notes are plain.
var childEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

var (
	ErrNotLinux = errors.New("tilism local runs on Linux in v0.1. Run tlmaccess-apply VERB as root.") //nolint:staticcheck // ST1005: the message is whole sentences, which end with a full stop
	ErrTooLong  = errors.New("the output is longer than the cap")
	ErrDeadline = errors.New("the server did not finish before the deadline")
	ErrMissing  = errors.New("the program is not there")
)

// Exec starts argv with exactly env, and returns its exit code once it has ended. A program that ended with a code is an
// exit and no error.
type Exec func(ctx context.Context, argv, env []string, stdin io.Reader, stdout, stderr io.Writer) (exit int, err error)

// Result is what a verb said. Cut is whether Stderr stopped at [MaxStderr].
type Result struct {
	Stdout, Stderr []byte
	Exit           int
	Cut            bool
}

// Runner runs the verbs of this machine. The zero value runs them on this machine, and only a test sets GOOS, Exec and Stat.
type Runner struct {
	// Terminal is whether Stdin is a terminal, so that sudo may ask for a password. Without one sudo is told not to ask (-n)
	// and gets no standard input.
	Terminal bool
	Stdin    io.Reader
	// Attended is whether this process has a controlling terminal, whose Ctrl-C reaches every process of the terminal's
	// foreground group, the root verb included.
	Attended bool
	GOOS     string
	Exec     Exec
	Stat     func(name string) (fs.FileInfo, error)
}

// Check refuses a platform that tlmaccess-apply is not run on from here.
func (r Runner) Check() error {
	if cmp.Or(r.GOOS, runtime.GOOS) != "linux" {
		return ErrNotLinux
	}
	return nil
}

// Installed is [ErrMissing] when tlmaccess-apply is not in the directory that the package puts it in. It starts nothing,
// so that a caller can ask before it asks the owner anything.
func (r Runner) Installed() error {
	stat := r.Stat
	if stat == nil {
		stat = os.Stat
	}
	if _, err := stat(applyPath); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrMissing, applyPath)
	}
	return nil
}

// Run runs verb, as root through sudo when root is set. It returns [ErrTooLong] as soon as the verb prints more than
// [MaxStdout] and kills it, and [ErrDeadline] after [hostanswer.OneShotWait]. A program that is not there is [ErrMissing].
func (r Runner) Run(ctx context.Context, verb Verb, root bool) (Result, error) {
	if err := r.Check(); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, hostanswer.OneShotWait)
	defer cancel()
	argv := r.argv(verb, root)
	var stdin io.Reader
	if r.Terminal {
		stdin = r.Stdin
	}
	out, errOut := capped.New(MaxStdout), capped.New(MaxStderr)
	run := r.Exec
	switch {
	case run != nil:
	case r.ownGroup(root):
		run = startInOwnGroup
	default:
		run = start
	}
	exit, err := run(ctx, argv, childEnv, stdin, stopAtCap{out, cancel}, errOut)
	switch {
	case out.Truncated():
		return Result{}, ErrTooLong
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return Result{}, ErrDeadline
	case errors.Is(err, fs.ErrNotExist):
		return Result{}, fmt.Errorf("%w: %s", ErrMissing, argv[0])
	case err != nil:
		return Result{}, err
	}
	return Result{Stdout: out.Bytes(), Stderr: errOut.Bytes(), Exit: exit, Cut: errOut.Truncated()}, nil
}

// ownGroup is whether a run starts in a process group of its own: a run as root that nobody attends, because classic sudo
// relays the SIGTERM of a cap or the deadline only from outside its group. A run that reads a password, or an attended
// one, stays in the terminal's foreground group.
func (r Runner) ownGroup(root bool) bool { return root && !r.Terminal && !r.Attended }

// Attended reports whether this process has a controlling terminal, by opening /dev/tty.
func Attended() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	_ = tty.Close()
	return true
}

// argv is the whole command line. A run as root names sudo by its path, and tlmaccess-apply is named by its directory in
// both runs.
func (r Runner) argv(verb Verb, root bool) []string {
	apply := []string{applyPath, string(verb)}
	switch {
	case !root:
		return apply
	case r.Terminal:
		return append([]string{sudo}, apply...)
	default:
		return append([]string{sudo, "-n"}, apply...)
	}
}

// Notes is what the verb said on standard error, a line each and each quoted, because the text is the server's and may hold
// escape sequences that rewrite the terminal. canon.Quote is not used because it clips a text at 32 bytes.
func (r Result) Notes() []string {
	var notes []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(r.Stderr)), "\n") {
		if line != "" {
			notes = append(notes, strconv.Quote(line))
		}
	}
	if r.Cut {
		notes = append(notes, "(more, which Tilism Access did not keep)")
	}
	return notes
}

func (r Result) Says(prefix string) bool {
	for line := range strings.SplitSeq(string(r.Stderr), "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// notInSudoers is what classic sudo (sudo.ws) says of a user that sudoers does not name, on a line with no "sudo: " prefix.
const notInSudoers = " is not in the sudoers file"

// RefusedBySudo is whether sudo ended the run before the verb spoke: a failure with no answer and none of tlmaccess-apply's
// own lines, whose standard error starts with sudo's or says that the user is not in sudoers. Sudo's prefix is required
// because systemd-run and a panicking Go runtime also fail silently, and those are failures of the host, not a refusal.
func (r Result) RefusedBySudo() bool {
	if r.Exit == 0 || len(r.Stdout) != 0 || r.Says(hostanswer.NotePrefix) {
		return false
	}
	return strings.HasPrefix(string(r.Stderr), "sudo: ") || strings.Contains(string(r.Stderr), notInSudoers)
}

// start is the real [Exec] for a run in this process's group. A run that ctx ends is sent SIGTERM, which sudo relays to the
// verb, where exec's default SIGKILL would end only sudo and leave the verb running as root. The program is killed if it has
// not ended after 1 second.
func start(ctx context.Context, argv, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return launch(ctx, false, argv, env, stdin, stdout, stderr)
}

// startInOwnGroup is [start] in a process group of its own, because classic sudo does not relay a signal from its command's
// group and would never pass the SIGTERM on to the verb. A run that may ask for a password does not use it, because only
// the terminal's foreground group can read the password.
func startInOwnGroup(ctx context.Context, argv, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return launch(ctx, true, argv, env, stdin, stdout, stderr)
}

func launch(ctx context.Context, ownGroup bool, argv, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: argv is [Runner.argv], whose program is fixed and whose verb is a constant
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, stdin, stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: ownGroup}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	var ended *exec.ExitError
	if errors.As(err, &ended) && ended.ExitCode() >= 0 {
		return ended.ExitCode(), nil
	}
	return 0, err
}

// stopAtCap ends the run as soon as the output is over its cap, so that a server that never stops sending is not read until
// the deadline.
type stopAtCap struct {
	*capped.Writer
	stop context.CancelFunc
}

func (w stopAtCap) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if w.Truncated() {
		w.stop()
	}
	return n, err
}
