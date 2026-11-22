package ownerssh_test

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/client/scan/scantest"
)

func TestRunExitReturnsTheStatusOfACommandAndFailsOnlyWhenSSHDid(t *testing.T) {
	limits := ownerssh.Limits{Deadline: 10 * time.Second, MaxStdout: 64, MaxStderr: 64}
	tests := []struct {
		name       string
		body       string
		limits     ownerssh.Limits
		wantStatus int
		wantOut    string
		wantErr    error
		wantText   string
		fails      bool
	}{
		{name: "a command that succeeds", body: `printf 'out'`, limits: limits, wantOut: "out"},
		{name: "a command that fails after it printed", body: `printf 'answer\n'; printf 'oops\n' >&2; exit 1`, limits: limits, wantStatus: 1, wantOut: "answer\n"},
		{name: "a command that fails with a status that is not 1", body: `exit 2`, limits: limits, wantStatus: 2},
		{name: "ssh's own status", body: `printf 'out'; echo 'Connection refused' >&2; exit 255`, limits: limits, fails: true, wantText: `"Connection refused"`},
		{name: "a signal", body: `kill -KILL $$`, limits: limits, fails: true},
		{name: "output over the cap", body: `printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'`, limits: limits, fails: true, wantErr: ownerssh.ErrTooLong},
		{name: "a command that outlives the deadline", body: `sleep 30`, limits: ownerssh.Limits{Deadline: 300 * time.Millisecond, MaxStdout: 64, MaxStderr: 64}, fails: true, wantErr: ownerssh.ErrDeadline},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scantest.FakeSSH(t, tt.body)
			got, err := ownerssh.RunExit(t.Context(), []string{"ssh", "host"}, strings.NewReader("in"), os.Environ(), tt.limits)
			if (err != nil) != tt.fails || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) || (tt.wantText != "" && (err == nil || !strings.Contains(err.Error(), tt.wantText))) {
				t.Fatalf("RunExit error = %v, want a failure: %v (wrapping %v and saying %q)", err, tt.fails, tt.wantErr, tt.wantText)
			}
			if string(got.Stdout) != tt.wantOut || got.Status != tt.wantStatus {
				t.Errorf("RunExit = status %d and %q, want %d and %q", got.Status, got.Stdout, tt.wantStatus, tt.wantOut)
			}
		})
	}
}

func TestRunStillFailsOnAnyStatusThatIsNotZero(t *testing.T) {
	scantest.FakeSSH(t, `printf 'answer\n'; exit 1`)
	out, err := ownerssh.Run(t.Context(), []string{"ssh", "host"}, nil, os.Environ(), ownerssh.Limits{Deadline: 10 * time.Second, MaxStdout: 64, MaxStderr: 64})
	var exit *exec.ExitError
	if len(out) != 0 || !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("Run = %q and %v, want no output and an exit error of status 1", out, err)
	}
}

type stuck struct{ release chan struct{} }

func (s stuck) Read([]byte) (int, error) {
	<-s.release
	return 0, io.EOF
}

func TestRunExitStopsAHostThatNeverTakesItsInput(t *testing.T) {
	scantest.FakeSSH(t, `sleep 30`)
	in := stuck{make(chan struct{})}
	t.Cleanup(func() { close(in.release) })
	start := time.Now()
	_, err := ownerssh.RunExit(t.Context(), []string{"ssh", "host"}, in, os.Environ(),
		ownerssh.Limits{Deadline: time.Minute, StdinDeadline: 300 * time.Millisecond, MaxStdout: 64, MaxStderr: 64})
	if !errors.Is(err, ownerssh.ErrStdinDeadline) || time.Since(start) > 20*time.Second {
		t.Errorf("RunExit = %v after %v, want ErrStdinDeadline long before the deadline of a minute", err, time.Since(start))
	}
}
