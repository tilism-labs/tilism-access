package cmdtab

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

const consoleSite = "https://console.example.com"

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runConsole(ctx context.Context, stdin io.Reader, run consoleRun, args ...string) (code, ran int, stdout, stderr *lockedBuffer) {
	table := Commands()
	for i := range table {
		if table[i].Name == "console" {
			table[i].Handler = consoleOver(func(ctx context.Context, path string, p console.Prompter) (console.Result, error) {
				ran++
				return run(ctx, path, p)
			})
		}
	}
	stdout, stderr = &lockedBuffer{}, &lockedBuffer{}
	none := func(string) string { return "" }
	env := Env{Machine: machine.New(none), Admin: keys.New(none), Stdin: stdin, Stdout: stdout, Stderr: stderr}
	code = Dispatch(ctx, table, env, slices.Concat([]string{"console"}, args))
	return code, ran, stdout, stderr
}

var purpose = console.Purpose{Site: consoleSite, Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", Service: "https://coord.example.com", Path: "/", Life: 5 * time.Minute}

func endsWith(printsLine bool, err error) consoleRun {
	return func(_ context.Context, path string, p console.Prompter) (console.Result, error) {
		if printsLine {
			p.Signed(purpose, time.Now())
		}
		return console.Result{Site: consoleSite, Path: path}, err
	}
}

func TestConsoleExitsByItsEnd(t *testing.T) {
	busy := fmt.Errorf("opening the state: %w", localstate.ErrBusy)
	tests := []struct {
		name       string
		args       []string
		run        consoleRun
		wantCode   int
		wantRan    int
		wantStdout string
		wantStderr string
	}{
		{"done", []string{"--json"}, endsWith(false, nil), ExitDone, 1, `"stage":"done"`, ""},
		{"a stop", []string{"--json"}, endsWith(false, console.ErrTimeout), ExitFailed, 1, `"stop":"timeout"`, "tilism: console: no browser"},
		{"a busy lock before any line", []string{"--json"}, endsWith(false, busy), ExitBusy, 1, "", "tilism: "},
		{"a locked read key before any line", []string{"--json"}, endsWith(false, keys.ErrReadKeyLocked), ExitLocked, 1, "", "tilism: "},
		{"a busy lock after a line", []string{"--json"}, endsWith(true, busy), ExitFailed, 1, `"stop":"other"`, "tilism: "},
		{"a path outside its grammar", []string{"--json", "--path", "//elsewhere.example.com"}, endsWith(false, nil), ExitUsage, 0, "", "tilism: console: the page"},
		{"an argument", []string{"servers"}, endsWith(false, nil), ExitUsage, 0, "", "tilism: console takes no arguments"},
		{"the terminal's form", nil, endsWith(false, nil), ExitDone, 1, "Signed in to the Console at " + consoleSite + ".", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, w := io.Pipe()
			defer func() { _ = w.Close() }()
			code, ran, stdout, stderr := runConsole(t.Context(), r, tt.run, tt.args...)
			last := lastOf(stdout.String())
			if code != tt.wantCode || ran != tt.wantRan || !strings.Contains(last, tt.wantStdout) || (tt.wantStdout == "") != (stdout.String() == "") {
				t.Errorf("exited %d after %d runs with stdout %q, want %d after %d with %s", code, ran, stdout.String(), tt.wantCode, tt.wantRan, tt.wantStdout)
			}
			if !strings.HasPrefix(stderr.String(), tt.wantStderr) || (tt.wantStderr == "") != (stderr.String() == "") {
				t.Errorf("stderr is %q, want it to start %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestSIGTERMCancelsBeforeTheTouchAndEndsTheWaitAfterIt(t *testing.T) {
	tests := []struct {
		name     string
		signed   bool
		wantCode int
		wantLast string
	}{
		{"before the touch", false, ExitFailed, `"stop":"cancelled"`},
		{"after signed", true, ExitDone, `"stage":"done"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			printed := make(chan struct{})
			run := func(ctx context.Context, path string, p console.Prompter) (console.Result, error) {
				res := console.Result{Site: consoleSite, Path: path}
				if tt.signed {
					p.Signed(purpose, time.Now())
					close(printed)
					<-ctx.Done()
					return res, nil
				}
				close(printed)
				if _, err := p.Code(ctx, console.CodeAsk{TriesLeft: 3, Purpose: purpose}); err != nil {
					return res, console.ErrCancelled
				}
				return res, nil
			}
			r, w := io.Pipe()
			defer func() { _ = w.Close() }()
			go func() {
				<-printed
				_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
			}()
			code, _, stdout, _ := runConsole(t.Context(), r, run, "--json")
			if last := lastOf(stdout.String()); code != tt.wantCode || !strings.Contains(last, tt.wantLast) {
				t.Errorf("exited %d with the last line %q, want %d and %s", code, last, tt.wantCode, tt.wantLast)
			}
		})
	}
}

func lastOf(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	return lines[len(lines)-1]
}
