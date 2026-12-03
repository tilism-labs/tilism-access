package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestArgvIsFixedWhateverTheCallersPathIs(t *testing.T) {
	t.Setenv("PATH", "/tmp")
	for _, c := range []struct {
		name     string
		root     bool
		terminal bool
		want     []string
	}{
		{"as root, with no terminal", true, false, []string{"/usr/bin/sudo", "-n", "/usr/sbin/tlmaccess-apply", "status"}},
		{"as root, at a terminal", true, true, []string{"/usr/bin/sudo", "/usr/sbin/tlmaccess-apply", "status"}},
		{"without root", false, false, []string{"/usr/sbin/tlmaccess-apply", "status"}},
		{"without root, at a terminal", false, true, []string{"/usr/sbin/tlmaccess-apply", "status"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			r := Runner{Terminal: c.terminal, GOOS: "linux", Exec: func(_ context.Context, argv, _ []string, _ io.Reader, _, _ io.Writer) (int, error) {
				got = slices.Clone(argv)
				return 0, nil
			}}
			if _, err := r.Run(t.Context(), Status, c.root); err != nil || !slices.Equal(got, c.want) {
				t.Errorf("Run started %q (%v), want %q", got, err, c.want)
			}
		})
	}
}

func TestStdinReachesTheChildOnlyAtATerminal(t *testing.T) {
	for _, terminal := range []bool{true, false} {
		in := strings.NewReader("")
		var got io.Reader
		r := Runner{Terminal: terminal, Stdin: in, GOOS: "linux", Exec: func(_ context.Context, _, _ []string, stdin io.Reader, _, _ io.Writer) (int, error) {
			got = stdin
			return 0, nil
		}}
		if _, err := r.Run(t.Context(), Rollback, true); err != nil || (got == io.Reader(in)) != terminal {
			t.Errorf("at a terminal %v the child's stdin is the caller's: %v (%v)", terminal, got == io.Reader(in), err)
		}
	}
}

func TestStartRunsTheProgramItIsGiven(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/tmp/x.so")
	var out, errOut bytes.Buffer
	exit, err := start(t.Context(), []string{"/usr/bin/env"}, childEnv, nil, &out, &errOut)
	if want := "PATH=/usr/sbin:/usr/bin:/sbin:/bin\nLC_ALL=C\n"; exit != 0 || err != nil || out.String() != want {
		t.Errorf("env printed %q with exit %d (%v), want exactly %q", out.String(), exit, err, want)
	}
	if exit, err := start(t.Context(), []string{"/bin/sh", "-c", "exit 3"}, childEnv, nil, io.Discard, io.Discard); exit != 3 || err != nil {
		t.Errorf("a child that exits 3 gave %d, %v; want 3 and no error", exit, err)
	}
	r := Runner{GOOS: "linux", Exec: func(ctx context.Context, argv, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
		return start(ctx, []string{"/nonexistent/tlmaccess-apply", "status"}, env, stdin, stdout, stderr)
	}}
	if _, err := r.Run(t.Context(), Status, false); !errors.Is(err, ErrMissing) {
		t.Errorf("a program that is not there gave %v, want ErrMissing", err)
	}
	r = Runner{GOOS: "linux", Exec: func(ctx context.Context, _, env []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
		return start(ctx, []string{"/bin/sh", "-c", "head -c 70000 /dev/zero; sleep 60"}, env, stdin, stdout, stderr)
	}}
	if _, err := r.Run(t.Context(), Status, false); !errors.Is(err, ErrTooLong) {
		t.Errorf("a child that prints 70,000 bytes gave %v, want ErrTooLong, and no wait for its sleep", err)
	}
}

func TestRunRefusesAPlatformThatIsNotLinux(t *testing.T) {
	r := Runner{GOOS: "darwin", Exec: func(context.Context, []string, []string, io.Reader, io.Writer, io.Writer) (int, error) {
		t.Error("a program was started")
		return 0, nil
	}}
	if _, err := r.Run(t.Context(), Status, true); !errors.Is(err, ErrNotLinux) {
		t.Errorf("Run gave %v, want ErrNotLinux", err)
	}
}

func TestNotesQuoteEachLineOfTheHostsStderr(t *testing.T) {
	for _, c := range []struct {
		name string
		res  Result
		want []string
	}{
		{"nothing", Result{}, nil},
		{"blank lines are dropped", Result{Stderr: []byte("\na\n\nb\n")}, []string{`"a"`, `"b"`}},
		{"a note longer than 32 bytes is whole", Result{Stderr: []byte(strings.Repeat("a", 40))}, []string{`"` + strings.Repeat("a", 40) + `"`}},
		{"an escape sequence", Result{Stderr: []byte("\x1b[2J\x07\r")}, []string{`"\x1b[2J\a"`}},
		{"a text that was cut", Result{Stderr: []byte("a"), Cut: true}, []string{`"a"`, "(more, which Tilism Access did not keep)"}},
	} {
		if got := c.res.Notes(); !slices.Equal(got, c.want) {
			t.Errorf("%s: Notes gave %q, want %q", c.name, got, c.want)
		}
	}
}

func TestEndingARunSendsSIGTERM(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	started := writerFunc(func(p []byte) (int, error) {
		cancel()
		return len(p), nil
	})
	script := "trap 'kill $!; exit 7' TERM; sleep 60 & echo started; wait"
	if exit, err := start(ctx, []string{"/bin/sh", "-c", script}, childEnv, nil, started, io.Discard); exit != 7 || err != nil {
		t.Errorf("a child that answers SIGTERM with exit 7 gave %d, %v; want 7 and no error", exit, err)
	}
}

func TestAnUnattendedRunLeadsItsOwnProcessGroup(t *testing.T) {
	for _, c := range []struct {
		name    string
		exec    Exec
		sameAsT bool
	}{
		{"an unattended run", startInOwnGroup, false},
		{"a run that may ask for a password", start, true},
	} {
		var out strings.Builder
		if _, err := c.exec(t.Context(), []string{"/bin/sh", "-c", "cut -d' ' -f5 /proc/$$/stat"}, childEnv, nil, &out, io.Discard); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := strings.TrimSpace(out.String()); (got == strconv.Itoa(syscall.Getpgrp())) != c.sameAsT {
			t.Errorf("%s: the child's process group is %s, and tilism's is %d, want the same group: %v", c.name, got, syscall.Getpgrp(), c.sameAsT)
		}
	}
}

func TestOnlyAnUnattendedRootRunGetsItsOwnGroup(t *testing.T) {
	for _, c := range []struct {
		name string
		r    Runner
		root bool
		want bool
	}{
		{"root, no terminal, nobody attends", Runner{}, true, true},
		{"root, stdin a file, a person at the terminal", Runner{Attended: true}, true, false},
		{"root, a terminal for the password", Runner{Terminal: true, Attended: true}, true, false},
		{"no root", Runner{}, false, false},
	} {
		if got := c.r.ownGroup(c.root); got != c.want {
			t.Errorf("%s: ownGroup = %v, want %v", c.name, got, c.want)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestOnlySudosOwnTextIsARefusalOfSudo(t *testing.T) {
	for _, c := range []struct {
		name string
		res  Result
		want bool
	}{
		{"sudo's refusal", Result{Stderr: []byte("sudo: a password is required\n"), Exit: 1}, true},
		{"classic sudo's refusal of a user that is not in sudoers, which has no prefix", Result{Stderr: []byte("alice is not in the sudoers file.\n"), Exit: 1}, true},
		{"systemd-run's failure under the verb, which has no prefix and is no refusal of sudo", Result{Stderr: []byte("Failed to connect to bus: No such file or directory\n"), Exit: 1}, false},
		{"the host's failure", Result{Stderr: []byte("tlmaccess-apply: status: no report\n"), Exit: 1}, false},
		{"a success with a sudo note", Result{Stderr: []byte("sudo: unable to resolve host\n")}, false},
		{"a sudo note before the host's own line", Result{Stderr: []byte("sudo: unable to resolve host\ntlmaccess-apply: status: no report\n"), Exit: 1}, false},
		{"a sudo note before the host's answer", Result{Stdout: []byte(`{"v":1}` + "\n"), Stderr: []byte("sudo: unable to resolve host\n"), Exit: 1}, false},
	} {
		if got := c.res.RefusedBySudo(); got != c.want {
			t.Errorf("%s: RefusedBySudo is %v, want %v", c.name, got, c.want)
		}
	}
}
