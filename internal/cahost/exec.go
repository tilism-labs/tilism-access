package cahost

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

// Command is 1 program that the install runs. Program is the name of a system tool, which [OSExec] finds in the system's
// directories, or the absolute path of the installed binary.
type Command struct {
	Program string
	Args    []string
	Stdin   []byte
	// As runs the program as that account with all its groups, and nil as the installer's own user.
	As *Account
}

type Exec interface {
	Run(ctx context.Context, c Command) ([]byte, error)
}

const (
	// callBound bounds 1 program. useradd waits for the password file's lock, and --init for the TPM.
	callBound   = time.Minute
	stdoutCap   = 64 << 10
	stderrCap   = 4 << 10
	stderrShown = 512
	// waitDelay bounds how long the pipes of a killed program are waited on, since a child of its own may hold them open.
	waitDelay = time.Second
)

// toolDirs are the directories that a system tool is looked for in, in order. A tool and each directory above it must be
// root's alone ([rootowned.Problem]).
var toolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

var ErrOutputTooLong = errors.New("cahost: a program wrote more output than the install reads")

// OSExec runs a [Command] on this machine. Every program runs by an absolute path that only root can replace, from the
// working directory /, with an environment of PATH and LANG=C and nothing else of the caller's, under a deadline, and with
// its output capped.
type OSExec struct {
	// Timeout bounds 1 program, and zero is a minute.
	Timeout time.Duration
}

// Run implements [Exec]. A program that exits non-zero, or runs past the deadline, is an error that holds the start of its
// standard error.
func (e OSExec) Run(ctx context.Context, c Command) ([]byte, error) {
	path, err := resolve(c.Program)
	if err != nil {
		return nil, err
	}
	bound := e.Timeout
	if bound == 0 {
		bound = callBound
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, c.Args...) //nolint:gosec // G204: path is root's own file by resolve, and Args is argv, never a shell line
	cmd.Env = []string{"PATH=" + strings.Join(toolDirs, ":"), "LANG=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = waitDelay
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	if c.As != nil {
		groups := make([]uint32, len(c.As.Groups))
		for i, g := range c.As.Groups {
			groups[i] = uint32(g) //nolint:gosec // G115: lookup read it from a gid that Atoi accepted as not negative
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
			Uid: uint32(c.As.UID), Gid: uint32(c.As.GID), Groups: groups, //nolint:gosec // G115: as above
		}}
	}
	out, errs := capped.New(stdoutCap), capped.New(stderrCap)
	cmd.Stdout, cmd.Stderr = out, errs
	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		err = fmt.Errorf("%w after %s", ctx.Err(), bound)
	case err == nil && out.Truncated():
		err = ErrOutputTooLong
	}
	if err != nil {
		return nil, fmt.Errorf("cahost: %s: %w%s", filepath.Base(path), err, shown(errs.Bytes()))
	}
	return out.Bytes(), nil
}

func shown(stderr []byte) string {
	stderr = bytes.TrimSpace(stderr)
	if len(stderr) == 0 {
		return ""
	}
	return fmt.Sprintf(": %q", stderr[:min(len(stderr), stderrShown)])
}

// resolve is the absolute path of program, which must be a regular executable file that [rootowned.Problem] accepts.
func resolve(program string) (string, error) {
	candidates := []string{program}
	if !strings.Contains(program, "/") {
		candidates = candidates[:0]
		for _, d := range toolDirs {
			candidates = append(candidates, filepath.Join(d, program))
		}
	}
	// A path that is relative or not clean is refused by [rootowned.Problem], so that no working directory decides what runs.
	unsafe := ""
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		if why := rootowned.Problem(p); why != "" {
			unsafe = cmp.Or(unsafe, why)
			continue
		}
		return p, nil
	}
	if unsafe != "" {
		return "", fmt.Errorf("cahost: %s can be replaced by someone other than root: %s", program, unsafe)
	}
	return "", fmt.Errorf("cahost: %s is not installed", program)
}
