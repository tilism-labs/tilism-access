package runnertest

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// host is what code under test takes: Fake must have every method of runner.Host.
type host interface {
	Combined(runner.Cmd) ([]byte, error)
	Output(runner.Cmd) ([]byte, error)
	Run(runner.Cmd) error
	Start(runner.Cmd) (runner.Proc, error)
	Path(string) (string, error)
	Kill(string, int, syscall.Signal) error
	WriteFile(string, []byte, os.FileMode) error
	WriteTemp(string, string, []byte, os.FileMode) (string, error)
	Rename(string, string) error
	Remove(string) error
	Symlink(string, string) error
	Mkdir(string, os.FileMode) error
	TryLock(string) (func() error, error)
}

var (
	_ host = (*runner.Host)(nil)
	_ host = (*Fake)(nil)
)

func TestFakeRefusesWhatHostRefusesOnEveryPlatform(t *testing.T) {
	f := &Fake{Have: map[string]bool{"id": true}}
	if _, err := f.Output(runner.Cmd{Name: "curl"}); !errors.Is(err, runner.ErrNotAllowed) {
		t.Errorf("Output(curl): %v", err)
	}
	if _, err := f.Output(runner.Cmd{Name: "id", Args: []string{"-u", "root"}}); !errors.Is(err, runner.ErrBadArgv) {
		t.Errorf("Output(id -u root): %v", err)
	}
	if _, err := f.Output(runner.Cmd{Name: "chpasswd", Args: []string{"-e"}, Stdin: strings.NewReader("root:$6$salt$hash\n")}); !errors.Is(err, runner.ErrBadStdin) {
		t.Errorf("Output(chpasswd -e) with another account on stdin: %v", err)
	}
	// Signal 0 delivers nothing, so a regressed guard cannot signal anything real.
	if err := f.Kill("sshd", 1, syscall.Signal(0)); !errors.Is(err, runner.ErrNotAllowed) {
		t.Errorf("Kill(sshd, 1): %v", err)
	}
	if err := f.Kill("curl", 2, syscall.Signal(0)); !errors.Is(err, runner.ErrNotAllowed) {
		t.Errorf("Kill(curl, 2): %v", err)
	}
	f.Runs = map[int]string{2: "sshd-session"}
	if err := f.Kill("sshd", 2, syscall.Signal(0)); !errors.Is(err, runner.ErrNotAllowed) {
		t.Errorf("Kill(sshd, 2) of a pid that runs sshd-session: %v", err)
	}
	if err := f.Kill("sshd-session", 2, syscall.Signal(0)); err != nil {
		t.Errorf("Kill(sshd-session, 2): %v", err)
	}
	if p, err := f.Path("id"); err != nil || p != "/usr/bin/id" {
		t.Errorf("Path(id) = %q, %v", p, err)
	}
	if _, err := f.Path("pw"); !errors.Is(err, runner.ErrNotInstalled) {
		t.Errorf("Path(pw) = %v", err)
	}
}
