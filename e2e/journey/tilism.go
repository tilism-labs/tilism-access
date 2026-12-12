package journey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tilism-labs/tlmaccess/e2e/procgroup"
	"github.com/tilism-labs/tlmaccess/internal/client/cmdtab"
)

const (
	// outputCap is how much of 1 run's output is kept. A program that writes more is still drained, so that it never blocks
	// on a full terminal, and a prompt that comes after the cap is not found.
	outputCap  = 1 << 20
	errorTail  = 1024
	runTimeout = 5 * time.Minute
	// drainWait is how long the output gets to end after the child has exited, which a grandchild that kept the terminal
	// open can prevent.
	drainWait  = time.Second
	statusPoll = 2 * time.Second
	// promptIdle is how long the output must stay silent, with an unanswered prompt at its end, before the run fails. A
	// prompt waits for a person, so a program that has printed 1 and then stops is not computing.
	promptIdle = 2 * time.Second
)

// Answer is 1 scripted reply: when Prompt appears in the output, after the earlier answers' prompts, Reply and a line end
// are typed.
type Answer struct{ Prompt, Reply string }

// Result is how a run ended. The terminal carries standard output and standard error as 1 stream, so there is 1 Output.
type Result struct {
	Exit   int
	Output []byte
}

// Tilism runs the built tlmaccess binary under a pseudo-terminal, as a person at a keyboard does. Its child gets the
// environment that [childEnv] builds, with every state directory under 1 home directory.
type Tilism struct {
	// Redact, when set, is applied to the output before any error of this driver cuts and quotes its end, so a cut inside a
	// secret leaves none of it. It does not touch [Result].Output, which a caller redacts itself.
	Redact func(text string) string

	bin, home string
	env       []string
	poll      time.Duration
	idle      time.Duration
	// killGroup sends a signal to the child's process group, and a test replaces it to see when. Nil is [procgroup.Signal].
	killGroup func(pgid int, sig syscall.Signal) error
}

// NewTilism returns the driver of the binary at bin, with state under home, a directory that the test removes when it ends,
// which also ends the read key's holder. extra may hold only [passable] variables, and a test process that sets a fake's
// variable is refused.
func NewTilism(bin, home string, extra ...string) (*Tilism, error) {
	if !filepath.IsAbs(bin) {
		return nil, fmt.Errorf("journey: the tlmaccess binary %q is not an absolute path", bin)
	}
	env, err := childEnv(os.Environ(), home, extra)
	if err != nil {
		return nil, err
	}
	return &Tilism{bin: bin, home: home, env: env, poll: statusPoll, idle: promptIdle}, nil
}

// Environ is a copy of the environment of the tlmaccess child, KEY=value entries, for a program that the journey starts and that
// must run with the same HOME and state directories.
func (t *Tilism) Environ() []string { return slices.Clone(t.env) }

// Run runs tlmaccess with args and types each answer when its prompt appears. A nonzero exit is a result, and a prompt that never
// appears, a prompt that no answer covers, a run that outlasts ctx and a run that a signal ended are errors. The error repeats
// the last 1 KiB of the output, with [Tilism].Redact applied.
func (t *Tilism) Run(ctx context.Context, answers []Answer, args ...string) (Result, error) {
	for _, a := range answers {
		if a.Prompt == "" {
			return Result{}, errors.New("journey: an answer has no prompt to wait for")
		}
	}
	return t.drive(ctx, args, func(ctx context.Context, term *terminal) error {
		for _, a := range answers {
			if err := term.out.expect(ctx, a.Prompt); err != nil {
				return err
			}
			if err := term.reply(a.Reply); err != nil {
				return err
			}
		}
		return nil
	})
}

type terminal struct {
	out    *output
	master *os.File
	exited <-chan struct{}
}

// reply types line and a line end, and records that the prompt before it is answered, so that the output's silence after it
// is not taken for a new prompt.
func (t *terminal) reply(line string) error {
	t.out.answered()
	_, err := t.master.WriteString(line + "\n")
	return err
}

// drive runs tlmaccess with args under a pseudo-terminal, lets talk hold the conversation, and then waits for the process. A
// talk that waits on the output returns its own error when the output stops at a prompt that it has no reply for.
func (t *Tilism) drive(ctx context.Context, args []string, talk func(context.Context, *terminal) error) (Result, error) {
	ctx, cancel := bounded(ctx, runTimeout)
	defer cancel()
	master, slave, err := openPTY()
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = master.Close() }()
	cmd := exec.CommandContext(ctx, t.bin, args...) //nolint:gosec // G204: the test names the binary, and NewTilism checks its path
	cmd.Env, cmd.Dir = t.env, t.home
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// The child leads its own session, so its pid is its process group's. The context's end kills the child, and
	// [procgroup.Group.Reap] kills the rest of the group once the child has exited, whatever made it exit.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	cmd.WaitDelay = drainWait
	err = cmd.Start()
	_ = slave.Close()
	if err != nil {
		return Result{}, fmt.Errorf("journey: start %s: %w", filepath.Base(t.bin), err)
	}
	out := capture(master, t.idle, t.Redact)
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = procgroup.New(cmd, t.killGroup).Reap()
		close(exited)
	}()
	if err = talk(ctx, &terminal{out: out, master: master, exited: exited}); err == nil {
		err = out.untilExit(exited)
	}
	if err != nil {
		return Result{}, abandon(cancel, exited, args, err)
	}
	select {
	case <-out.done:
	case <-time.After(drainWait):
	}
	res := Result{Output: out.bytes()}
	var exit *exec.ExitError
	switch {
	case waitErr == nil:
	// Before the exit code, which the same error may hold: a group that could not be killed leaves a process that outlives the
	// run, and a nonzero exit is a result that a test expects.
	case errors.Is(waitErr, procgroup.ErrKill):
		return res, fmt.Errorf("journey: tlmaccess %q: %w; its output ends %s", args, waitErr, quoteTail(res.Output, t.Redact))
	case errors.As(waitErr, &exit) && exit.ExitCode() >= 0:
		res.Exit = exit.ExitCode()
	case ctx.Err() != nil:
		return res, fmt.Errorf("journey: tlmaccess %q did not end: %w; its output ends %s", args, ctx.Err(), quoteTail(res.Output, t.Redact))
	default:
		return res, fmt.Errorf("journey: tlmaccess %q: %w; its output ends %s", args, waitErr, quoteTail(res.Output, t.Redact))
	}
	return res, nil
}

// abandon ends a run that cannot go on, and waits until the child is gone, so that nothing of it outlives the error.
func abandon(cancel context.CancelFunc, exited <-chan struct{}, args []string, err error) error {
	cancel()
	<-exited
	return fmt.Errorf("journey: tlmaccess %q: %w", args, err)
}

var errNoPTY = errors.New("journey: a pseudo-terminal is made on Linux only")

var (
	errOutputEnded = errors.New("the output ended before the prompt")
	errUnanswered  = errors.New("the output stopped at a prompt that no answer covers")
)

type output struct {
	mu     sync.Mutex
	buf    []byte
	pos    int
	typed  int
	last   time.Time
	idle   time.Duration
	redact func(string) string // [Tilism].Redact, which the errors of this output apply before they cut it
	poke   chan struct{}
	done   chan struct{}
}

// capture reads r until any read error, because a pseudo-terminal's master returns EIO once no process holds the slave.
// redact, which may be nil, is applied to the output before its errors cut it.
func capture(r *os.File, idle time.Duration, redact func(string) string) *output {
	o := &output{poke: make(chan struct{}, 1), done: make(chan struct{}), idle: idle, redact: redact, last: time.Now()}
	go func() {
		defer close(o.done)
		chunk := make([]byte, 4096)
		for {
			n, err := r.Read(chunk)
			o.mu.Lock()
			o.buf = append(o.buf, chunk[:min(n, max(0, outputCap-len(o.buf)))]...)
			o.last = time.Now()
			o.mu.Unlock()
			select {
			case o.poke <- struct{}{}:
			default:
			}
			if err != nil {
				return
			}
		}
	}()
	return o
}

func (o *output) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.buf)
}

func (o *output) answered() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.typed = len(o.buf)
}

// pending is the prompt that the output has stopped at: an unfinished last line after the last typed answer, ending in ":",
// "?", "] " or "> ", with no byte after it for the idle time. The caller holds mu.
func (o *output) pending() (string, bool) {
	from := max(o.pos, o.typed)
	if nl := bytes.LastIndexByte(o.buf, '\n'); nl >= from {
		from = nl + 1
	}
	raw := string(o.buf[from:])
	line := strings.TrimSpace(raw)
	asks := strings.HasSuffix(line, ":") || strings.HasSuffix(line, "?") || strings.HasSuffix(raw, "] ") || strings.HasSuffix(raw, "> ")
	return line, asks && time.Since(o.last) >= o.idle
}

func (o *output) unanswered(line string) error {
	return fmt.Errorf("%w: its last line is %s", errUnanswered, quoteTail([]byte(line), o.redact))
}

// expect waits until prompt appears after the last prompt that it found, and moves past it. It fails at once, and not at
// ctx's deadline, when the output stops at another prompt.
func (o *output) expect(ctx context.Context, prompt string) error {
	ended := false
	for {
		o.mu.Lock()
		i := bytes.Index(o.buf[o.pos:], []byte(prompt))
		if i >= 0 {
			o.pos += i + len(prompt)
		}
		stuck, isStuck := o.pending()
		o.mu.Unlock()
		switch {
		case i >= 0:
			return nil
		case isStuck:
			return fmt.Errorf("while waiting for %q: %w", prompt, o.unanswered(stuck))
		case ended:
			return fmt.Errorf("%w %q; the output ends %s", errOutputEnded, prompt, quoteTail(o.bytes(), o.redact))
		}
		select {
		case <-o.poke:
		case <-time.After(o.idle):
		case <-o.done:
			ended = true // search once more, because the last bytes may have come with the end
		case <-ctx.Done():
			return fmt.Errorf("no prompt %q before %w; the output ends %s", prompt, ctx.Err(), quoteTail(o.bytes(), o.redact))
		}
	}
}

func (o *output) stalled(exited <-chan struct{}) error {
	select {
	case <-exited:
		return nil
	default:
	}
	o.mu.Lock()
	stuck, isStuck := o.pending()
	o.mu.Unlock()
	if isStuck {
		return o.unanswered(stuck)
	}
	return nil
}

// untilExit waits until exited closes and fails at once when the output stops at a prompt, because no answer is left and
// the child would wait for ctx's deadline. It does not watch ctx: the kill at ctx's end closes exited.
func (o *output) untilExit(exited <-chan struct{}) error {
	for {
		select {
		case <-exited:
			return nil
		case <-o.poke:
		case <-time.After(o.idle):
			if err := o.stalled(exited); err != nil {
				return err
			}
		}
	}
}

// quoteTail is the last [errorTail] bytes of b as a quoted string. redact, when not nil, is applied to all of b first,
// because a secret that the cut ran through would otherwise leave its trailing part.
func quoteTail(b []byte, redact func(string) string) string {
	if redact != nil {
		b = []byte(redact(string(b)))
	}
	return strconv.Quote(string(b[max(0, len(b)-errorTail):]))
}

func bounded(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

func appliedLine(host string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(host) + `: applied version (\d+), expected (\d+),`)
}

func lookLine(host string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(host) + `: `)
}

// WaitApplied runs `tlmaccess status HOST` every 2 s until the host's line says it applied the version it should run and status
// exits 0, or exits 3 with no look line under that host. A ctx without a deadline gets 5 minutes, and a host that never gets
// there is an error with the last status.
func (t *Tilism) WaitApplied(ctx context.Context, host string) error {
	ctx, cancel := bounded(ctx, runTimeout)
	defer cancel()
	line, look := appliedLine(host), lookLine(host)
	for {
		res, err := t.Run(ctx, nil, "status", host)
		if err != nil {
			return fmt.Errorf("journey: wait for %s to apply: %w", host, err)
		}
		m := line.FindSubmatch(res.Output)
		counted := res.Exit == 0 || (res.Exit == cmdtab.ExitLook && !look.Match(res.Output))
		if m != nil && bytes.Equal(m[1], m[2]) && counted {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("journey: %s did not apply the expected version: %w; status exited %d and ends %s", host, ctx.Err(), res.Exit, quoteTail(res.Output, t.Redact))
		case <-time.After(t.poll):
		}
	}
}
