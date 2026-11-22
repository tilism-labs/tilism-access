// Package ownerssh runs the owner's own ssh, which logs in with the key in the owner's agent. [Run] gives every command
// the same environment, a deadline and caps on what ssh says back, and the command line and limits are the caller's.
package ownerssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

var (
	ErrTooLong       = errors.New("the output is longer than the cap")
	ErrDeadline      = errors.New("the host did not finish before the deadline")
	ErrStdinDeadline = errors.New("the host did not take its input before the deadline")
)

// StatusSSH is the exit status that ssh itself ends with when it could not connect or lost the connection. A command that
// ends with it on the host can't be told from that, so [RunExit] reads it as ssh's failure.
const StatusSSH = 255

// Limits bound 1 run of ssh. The caller sets every one, because Run has no default for a limit that was left at zero.
type Limits struct {
	Deadline time.Duration
	// StdinDeadline, when it is not zero, is how long ssh may take to be given all of its standard input and have it closed;
	// when it passes, ssh is killed and the error is [ErrStdinDeadline]. Zero leaves the input to Deadline alone.
	StdinDeadline time.Duration
	// MaxStdout is how much of ssh's standard output is read. More than this is [ErrTooLong], and ssh is killed.
	MaxStdout int
	MaxStderr int
	// StderrTail keeps the last MaxStderr bytes of ssh's standard error and not the first, because a host sets any banner
	// as long as it likes before the command's text.
	StderrTail bool
}

type Result struct {
	Stdout, Stderr []byte
	Status         int
}

type ran struct {
	stdout, stderr []byte
	err            error
}

// Run starts argv, an ssh command line that it passes on as it is, with stdin as its standard input and returns what it
// printed; an empty argv panics. ssh is killed at the deadline or once its output is over MaxStdout, and a status other than
// 0 is an error that drops the output.
func Run(ctx context.Context, argv []string, stdin io.Reader, environ []string, l Limits) ([]byte, error) {
	r, err := execute(ctx, argv, stdin, environ, l)
	switch {
	case err != nil:
		return nil, err
	case r.err != nil:
		return nil, sshFailed(r)
	}
	return r.stdout, nil
}

// RunExit is [Run] for a caller that reads the output of a command that failed on the host: it returns what the command
// printed and its status, and an error only when ssh did not run it to its end.
func RunExit(ctx context.Context, argv []string, stdin io.Reader, environ []string, l Limits) (Result, error) {
	r, err := execute(ctx, argv, stdin, environ, l)
	if err != nil {
		return Result{}, err
	}
	var exit *exec.ExitError
	switch {
	case r.err == nil:
		return Result{Stdout: r.stdout, Stderr: r.stderr}, nil
	case errors.As(r.err, &exit) && exit.ExitCode() >= 0 && exit.ExitCode() != StatusSSH:
		return Result{Stdout: r.stdout, Stderr: r.stderr, Status: exit.ExitCode()}, nil
	}
	return Result{}, sshFailed(r)
}

// execute runs argv under l. Its error is only a limit that was passed, and r.err is the process's own, which only a
// caller that has read the limits may look at.
func execute(ctx context.Context, argv []string, stdin io.Reader, environ []string, l Limits) (r ran, err error) {
	ctx, cancel := context.WithTimeout(ctx, l.Deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: the caller's fixed ssh line, which it checked
	cmd.Env = Env(environ)
	out := capped.New(l.MaxStdout)
	var errText interface {
		io.Writer
		Bytes() []byte
	} = capped.New(l.MaxStderr)
	if l.StderrTail {
		errText = capped.NewTail(l.MaxStderr)
	}
	cmd.Stdout, cmd.Stderr = stopAtCap{out, cancel}, errText
	cmd.WaitDelay = time.Second
	var late atomic.Bool
	if l.StdinDeadline > 0 && stdin != nil {
		r.err = runBoundedInput(cmd, stdin, l.StdinDeadline, func() { late.Store(true); cancel() })
	} else {
		cmd.Stdin = stdin
		r.err = cmd.Run()
	}
	switch {
	case out.Truncated():
		return ran{}, ErrTooLong
	case late.Load():
		return ran{}, ErrStdinDeadline
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return ran{}, ErrDeadline
	}
	r.stdout, r.stderr = out.Bytes(), errText.Bytes()
	return r, nil
}

// runBoundedInput runs cmd with stdin written by a goroutine, and calls expired when writing it has not ended within d.
func runBoundedInput(cmd *exec.Cmd, stdin io.Reader, d time.Duration, expired func()) error {
	pipe, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	timer := time.AfterFunc(d, expired)
	defer timer.Stop()
	go func() {
		_, _ = io.Copy(pipe, stdin)
		_ = pipe.Close()
		timer.Stop()
	}()
	return cmd.Wait()
}

func sshFailed(r ran) error {
	first, _, _ := strings.Cut(strings.TrimSpace(string(r.stderr)), "\n")
	return fmt.Errorf("ssh failed (%w): %s", r.err, canon.Quote([]byte(first)))
}

// Options are the words after the program name that every ssh command line of the owner's tool starts with, which leave
// nothing but a known_hosts file to vouch for a host key. ssh keeps the first value that it reads for an option and reads
// the command line before the owner's config, so the owner's config cannot turn them back on. It returns a new slice, so
// that no caller can change what another runs.
func Options(ctx context.Context, environ []string) []string {
	opts := []string{"-a", "-x", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
		"-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=8", "-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "VerifyHostKeyDNS=no"}
	if hasGSSAPIKeyExchange(ctx, environ) {
		opts = append(opts, "-o", "GSSAPIKeyExchange=no")
	}
	return opts
}

var probeLimits = Limits{Deadline: 5 * time.Second, MaxStdout: 64 << 10, MaxStderr: 1 << 10}

// hasGSSAPIKeyExchange is whether the ssh that the process's PATH finds lists the GSSAPIKeyExchange option in `ssh -G`,
// probed on every call with the owner's config left out. A probe that fails is taken as yes, so an ssh that lacks the option
// refuses the line rather than running one that may take the host's key from a ticket.
func hasGSSAPIKeyExchange(ctx context.Context, environ []string) bool {
	dump, err := Run(ctx, []string{"ssh", "-F", "/dev/null", "-G", "localhost"}, nil, environ, probeLimits)
	return err != nil || bytes.Contains(dump, []byte("\ngssapikeyexchange "))
}

// Env is the environment of ssh: what OpenSSH needs from environ and the owner's agent, and no askpass program, so that
// nothing in the shell can answer a prompt that BatchMode already forbids.
func Env(environ []string) []string {
	noAskpass := slices.DeleteFunc(slices.Clone(environ), func(kv string) bool { return strings.HasPrefix(kv, "SSH_ASKPASS=") })
	env := signer.OpenSSHEnv(noAskpass, "SSH_ASKPASS_REQUIRE=never")
	for _, kv := range environ {
		if strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			env = append(env, kv)
		}
	}
	return env
}

// stopAtCap ends the run as soon as the output is over its cap, so that a host that never stops sending is not read until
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
