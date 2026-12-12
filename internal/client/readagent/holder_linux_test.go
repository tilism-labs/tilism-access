package readagent

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

func startHolder(t *testing.T, pub ssh.PublicKey, key []byte) (sock string, pid int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	noEnv := func(string) string { return "" }
	state := shortDir(t)
	if err := Start(t.Context(), exe, noEnv, state, pub, key); err != nil {
		t.Fatal(err)
	}
	sock, err = SocketPath(noEnv, state, pub)
	if err != nil {
		t.Fatal(err)
	}
	pid = holderPID(t, sock)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return sock, pid
}

func holderPID(t *testing.T, sock string) int {
	t.Helper()
	want := []byte("tlmaccess\x00read-agent\x00--socket\x00" + sock + "\x00")
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		if cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && bytes.Equal(cmdline, want) {
			return pid
		}
	}
	t.Fatalf("no process runs the holder of %s", sock)
	return 0
}

func TestStartOnARunningHolderIsErrAlreadyRunning(t *testing.T) {
	s, key := newKey(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sock, _ := startHolder(t, s.PublicKey(), key)
	state := filepath.Dir(filepath.Dir(sock))
	err = Start(t.Context(), exe, func(string) string { return "" }, state, s.PublicKey(), key)
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("Start on a running holder = %v, want ErrAlreadyRunning", err)
	}
	if _, err := Dial(t.Context(), func(string) string { return "" }, state, s.PublicKey()); err != nil {
		t.Errorf("the holder does not answer after the second Start: %v", err)
	}
}

func TestHolderOutlivesTheProcessThatStartedIt(t *testing.T) {
	pub, err := ssh.NewPublicKey(starterKey().Public())
	if err != nil {
		t.Fatal(err)
	}
	state := shortDir(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	starter := exec.CommandContext(t.Context(), exe, starterArg) //nolint:gosec // G204: the test binary itself
	starter.Dir = state
	starter.Env = []string{}
	starter.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := starter.CombinedOutput(); err != nil {
		t.Fatalf("the starter failed: %v\n%s", err, out)
	}
	noEnv := func(string) string { return "" }
	sock, err := SocketPath(noEnv, state, pub)
	if err != nil {
		t.Fatal(err)
	}
	pid := holderPID(t, sock)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if ppid, session := holderStat(t, pid); session != pid || ppid == starter.Process.Pid {
		t.Errorf("the holder's session is %d and its parent %d, want its own session, %d, and a parent other than the ended starter, %d", session, ppid, pid, starter.Process.Pid)
	}
	if _, err := Dial(t.Context(), noEnv, state, pub); err != nil {
		t.Errorf("the holder does not answer after its starter ended: %v", err)
	}
}

func holderStat(t *testing.T, pid int) (ppid, session int) {
	t.Helper()
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 4 {
		t.Fatalf("/proc/%d/stat has too few fields: %q", pid, stat)
	}
	ppid, err = strconv.Atoi(string(fields[1]))
	if err != nil {
		t.Fatal(err)
	}
	session, err = strconv.Atoi(string(fields[3]))
	if err != nil {
		t.Fatal(err)
	}
	return ppid, session
}

func TestReadAgentGetsTheKeyOnlyOnItsPipe(t *testing.T) {
	s, key := newKey(t)
	canary := bytes.Split(key, []byte("\n"))[1]
	sock, pid := startHolder(t, s.PublicKey(), key)
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cmdline, canary) {
		t.Error("the key is on the holder's command line")
	}
	err = filepath.WalkDir(filepath.Dir(sock), func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		if content, err := os.ReadFile(path); err != nil || bytes.Contains(content, canary) { //nolint:gosec // G304: a file of the test's own temporary directory
			t.Errorf("the key is in %s (read: %v)", path, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReadAgentMemoryIsClosedToTheUsersOtherProcesses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read any process's memory")
	}
	s, key := newKey(t)
	_, pid := startHolder(t, s.PublicKey(), key)
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err == nil {
		_ = f.Close()
		t.Fatal("this user's process opened the holder's memory")
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Fatalf("opening the holder's memory = %v, want %v", err, syscall.EACCES)
	}
}

func TestTracerFaultRefusesATracer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		ok     bool
	}{
		{"no tracer", "Name:\ttilism\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n", true},
		{"a tracer", "Name:\ttilism\nTracerPid:\t4242\nUid:\t1000\t1000\t1000\t1000\n", false},
		{"no TracerPid line", "Name:\ttilism\nUid:\t1000\t1000\t1000\t1000\n", false},
		{"a TracerPid that is no number", "Name:\ttilism\nTracerPid:\tx\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tracerFault([]byte(tc.status)); (err == nil) != tc.ok {
				t.Fatalf("tracerFault = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
