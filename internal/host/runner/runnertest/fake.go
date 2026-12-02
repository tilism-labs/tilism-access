// Package runnertest is the recording stand-in for runner.Host in tests, and is never linked into a shipped binary. Commands are refused as Host would refuse them and
// otherwise answered by Script, and file changes go to the real filesystem and are recorded in a log that golden tests compare byte for byte.
package runnertest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

type Fake struct {
	// Script answers a command with its output and error. nil answers "" and success.
	Script func(runner.Cmd) ([]byte, error)
	// Have lists the names Path finds, at /usr/bin/<name>. Any other listed name is runner.ErrNotInstalled.
	Have map[string]bool
	// Subst rewrites real paths in the log to stable ones, in the order given: {"/tmp/x123", "$TMP"}.
	Subst [][2]string
	// Rewrite replaces whatever varies from run to run (random temp names, hashes) after Subst.
	Rewrite []Rewrite
	// Runs maps a pid to the listed program name whose file it runs, which Kill checks as Host checks the file. A pid
	// that is not in it runs none, so Kill refuses it.
	Runs map[int]string

	mu   sync.Mutex
	log  []string
	disk runner.Host // its zero value changes real files
}

type Exit struct{ Code int }

func (e Exit) Error() string { return fmt.Sprintf("exit status %d", e.Code) }
func (e Exit) ExitCode() int { return e.Code }

type Rewrite struct {
	Re *regexp.Regexp
	To string
}

func (f *Fake) norm(s string) string {
	for _, p := range f.Subst {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	for _, r := range f.Rewrite {
		s = r.Re.ReplaceAllString(s, r.To)
	}
	return s
}

func (f *Fake) add(format string, a ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, f.norm(fmt.Sprintf(format, a...)))
}

func (f *Fake) Log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.log) == 0 {
		return ""
	}
	return strings.Join(f.log, "\n") + "\n"
}

func (f *Fake) Reset() { f.mu.Lock(); f.log = nil; f.mu.Unlock() }

func argv(c runner.Cmd) string {
	q := make([]string, 0, 1+len(c.Args))
	for _, s := range append([]string{c.Name}, c.Args...) {
		q = append(q, fmt.Sprintf("%q", s))
	}
	return strings.Join(q, " ")
}

// record logs c, unless Host would refuse its name, its argv or its standard input, which is the error returned instead.
// It sets c.Stdin to the reader that Host would give the child.
func (f *Fake) record(kind string, c *runner.Cmd) error {
	if err := runner.CheckArgv(c.Name, c.Args, f.look); err != nil {
		return err
	}
	stdin, err := runner.CheckStdin(c.Name, c.Args, c.Stdin)
	if err != nil {
		return err
	}
	c.Stdin = stdin
	f.add("%s %s", kind, argv(*c))
	if c.Ctx != nil {
		_, ok := c.Ctx.Deadline()
		f.add("  deadline %v", ok)
	}
	return nil
}

// RunReal answers c with the real runner h: as Run when c has a Stdout, and as Combined otherwise.
func RunReal(h *runner.Host, c runner.Cmd) ([]byte, error) {
	if c.Stdout != nil {
		return nil, h.Run(c)
	}
	return h.Combined(c)
}

func (f *Fake) answer(c runner.Cmd) ([]byte, error) {
	if f.Script == nil {
		return nil, nil
	}
	return f.Script(c)
}

func (f *Fake) Combined(c runner.Cmd) ([]byte, error) {
	if err := f.record("combined", &c); err != nil {
		return nil, err
	}
	return f.answer(c)
}

func (f *Fake) Output(c runner.Cmd) ([]byte, error) {
	if err := f.record("output", &c); err != nil {
		return nil, err
	}
	return f.answer(c)
}

func (f *Fake) Run(c runner.Cmd) error {
	if err := f.record("run", &c); err != nil {
		return err
	}
	out, err := f.answer(c)
	if c.Stdout != nil {
		_, _ = c.Stdout.Write(out)
	}
	return err
}

type proc struct{ f *Fake }

func (p proc) Kill() error    { p.f.add("proc kill"); return nil }
func (p proc) Wait() error    { return nil }
func (p proc) Release() error { p.f.add("proc release"); return nil }

func (f *Fake) Start(c runner.Cmd) (runner.Proc, error) {
	if err := f.record("start", &c); err != nil {
		return nil, err
	}
	if c.Setsid {
		f.add("  setsid")
	}
	if _, err := f.answer(c); err != nil {
		return nil, err
	}
	return proc{f}, nil
}

func (f *Fake) look(name string) (string, error) {
	if err := runner.Listed(name); err != nil {
		return "", err
	}
	if f.Have[name] {
		return "/usr/bin/" + name, nil
	}
	return "", fmt.Errorf("%w: %s", runner.ErrNotInstalled, name)
}

func (f *Fake) Path(name string) (string, error) {
	p, err := f.look(name)
	switch {
	case err == nil:
		f.add("path %s found", name)
	case errors.Is(err, runner.ErrNotInstalled):
		f.add("path %s missing", name)
	}
	return p, err
}

func (f *Fake) RunsProgram(name string, pid int) bool { return f.Runs[pid] == name }

// Kill refuses what Host would refuse: a name, a pid, and a pid that is not running the named program, which the Fake
// decides from Runs. It logs the rest.
func (f *Fake) Kill(name string, pid int, sig syscall.Signal) error {
	if err := runner.Listed(name); err != nil {
		return err
	}
	if err := runner.CheckPID(pid); err != nil {
		return err
	}
	if f.Runs[pid] != name {
		return fmt.Errorf("%w: pid %d does not run %s", runner.ErrNotAllowed, pid, name)
	}
	f.add("kill %s %d %d", name, pid, int(sig))
	return nil
}

// body is b as lines of the log, each after " | ". Data that holds a NUL is binary and is a hex dump after " x ", so that the
// log stays text that a golden file holds.
func body(b []byte) string {
	var sb bytes.Buffer
	if bytes.IndexByte(b, 0) >= 0 {
		for l := range strings.Lines(hex.Dump(b)) {
			sb.WriteString("    x " + l)
		}
		return sb.String()
	}
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l != "" {
			sb.WriteString("    | " + l)
			if !strings.HasSuffix(l, "\n") {
				sb.WriteString("\\ no newline\n")
			}
		}
	}
	return sb.String()
}

func (f *Fake) WriteFile(path string, data []byte, mode os.FileMode) error {
	f.add("write %s %04o\n%s", path, mode.Perm(), strings.TrimSuffix(body(data), "\n"))
	return f.disk.WriteFile(path, data, mode)
}

func (f *Fake) CreateFile(path string, mode os.FileMode) (*os.File, error) {
	f.add("create %s %04o", path, mode.Perm())
	return f.disk.CreateFile(path, mode)
}

func (f *Fake) WriteTemp(dir, prefix string, data []byte, mode os.FileMode) (string, error) {
	name, err := f.disk.WriteTemp(dir, prefix, data, mode)
	f.add("writetemp %s %04o\n%s", name, mode.Perm(), strings.TrimSuffix(body(data), "\n"))
	return name, err
}

func (f *Fake) Rename(a, b string) error {
	f.add("rename %s %s", a, b)
	return f.disk.Rename(a, b)
}

func (f *Fake) Remove(path string) error {
	f.add("remove %s", path)
	return f.disk.Remove(path)
}

func (f *Fake) Mkdir(path string, mode os.FileMode) error {
	f.add("mkdir %s %04o", path, mode.Perm())
	return f.disk.Mkdir(path, mode)
}

func (f *Fake) TryLock(path string) (func() error, error) {
	f.add("lock %s", path)
	return f.disk.TryLock(path)
}

func (f *Fake) Symlink(target, link string) error {
	f.add("symlink %s %s", target, link)
	return f.disk.Symlink(target, link)
}
