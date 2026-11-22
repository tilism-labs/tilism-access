package journey

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/procgroup"
)

func fakeTilism(t *testing.T, script string) *Tilism {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "tilism")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+script), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatal(err)
	}
	tl, err := NewTilism(bin, dir)
	if err != nil {
		t.Fatal(err)
	}
	tl.poll = 10 * time.Millisecond
	tl.idle = 300 * time.Millisecond
	return tl
}

func skipWithoutPTY(t *testing.T) {
	t.Helper()
	master, slave, err := openPTY()
	if errors.Is(err, errNoPTY) {
		t.Skip(err)
	}
	if err == nil {
		_ = master.Close()
		_ = slave.Close()
	}
}

func TestTilismTypesEachAnswerAtItsPrompt(t *testing.T) {
	skipWithoutPTY(t)
	const ask = `test -t 0 -a -t 1 || { echo "no terminal"; exit 9; }
printf 'Name: '; read n; printf 'Passphrase: '; read p
echo "hello $n, $p"; exit 4
`
	for _, c := range []struct {
		name    string
		answers []Answer
		wantErr bool
	}{
		{"answers in order, on a terminal, and a nonzero exit is a result", []Answer{{"Name:", "ada"}, {"Passphrase:", "s3"}}, false},
		{"a prompt that never comes names itself and what came", []Answer{{"Name:", "ada"}, {"Passphrase:", "s3"}, {"Token:", "x"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			res, err := fakeTilism(t, ask).Run(ctx, c.answers)
			if c.wantErr {
				if err == nil || !strings.Contains(err.Error(), `"Token:"`) || !strings.Contains(err.Error(), "hello ada") {
					t.Errorf("Run returned %v, want an error that names the prompt and holds the output", err)
				}
				return
			}
			if err != nil || res.Exit != 4 || !strings.Contains(string(res.Output), "hello ada, s3\n") || strings.Contains(string(res.Output), "\r") {
				t.Errorf("Run = exit %d, %q, %v, want exit 4 and the 2 answers in the output with plain line ends", res.Exit, res.Output, err)
			}
			// With echo on, the terminal would print each answer where it was typed, after its prompt.
			if out := string(res.Output); strings.Contains(out, "Name: ada") || strings.Contains(out, "Passphrase: s3") {
				t.Errorf("the output %q holds an answer after its prompt, so the terminal echoes", out)
			}
		})
	}
}

func TestRunFailsAtAPromptThatNoAnswerCovers(t *testing.T) {
	skipWithoutPTY(t)
	const ask = `printf 'Name: '; read n; printf 'Enter token: '; read p; echo done`
	for _, c := range []struct {
		name    string
		script  string
		answers []Answer
		stuckAt string
	}{
		{"after the last answer", ask, []Answer{{"Name:", "ada"}}, "Enter token:"},
		{"in place of the prompt that an answer waits for", ask, []Answer{{"Passphrase:", "s3"}}, "Name:"},
		{"a confirmation that ends in [y/N]", `printf 'Is that your account? [y/N] '; read a; echo done`, nil, "Is that your account?"},
		{"a question that ends in a line of \"> \"", `printf 'Name this key (lower-case letters, digits, - and _):\n> '; read a; echo done`, nil, `">"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			start := time.Now()
			_, err := fakeTilism(t, c.script).Run(ctx, c.answers)
			if !errors.Is(err, errUnanswered) || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), c.stuckAt) {
				t.Errorf("Run returned %v, want errUnanswered with the text of the prompt", err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Errorf("Run took %v, want it to fail soon after the output went silent", took)
			}
		})
	}
}

func TestRunGivesTheChildTheScrubbedEnvironment(t *testing.T) {
	skipWithoutPTY(t)
	t.Setenv("SSH_AUTH_SOCK", "/canary/agent.sock")
	t.Setenv("TILISM_STATE", "/canary/state")
	t.Setenv("TERM", "xterm-256color")
	tl := fakeTilism(t, `echo "sock=${SSH_AUTH_SOCK-unset}"; echo "home=$HOME"; echo "state=$TILISM_STATE"; echo "term=$TERM"; echo "dir=$(pwd -P)"`)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	res, err := tl.Run(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(tl.home)
	if err != nil {
		t.Fatal(err)
	}
	want := "sock=unset\nhome=" + tl.home + "\nstate=" + filepath.Join(tl.home, "owner") + "\nterm=dumb\ndir=" + dir + "\n"
	if string(res.Output) != want {
		t.Errorf("the child printed %q, want %q", res.Output, want)
	}
}

func TestWaitAppliedPollsUntilTheVersionsMatch(t *testing.T) {
	skipWithoutPTY(t)
	// The Nth run prints applied version N, and the head expects version 3.
	const status = `n=$(cat "$HOME/n" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$HOME/n"
echo "web1: applied version $n, expected 3, reported 1s ago, pin known-hosts"; exit 3
`
	for _, c := range []struct {
		name    string
		host    string
		timeout time.Duration
		wantErr bool
	}{
		{"returns when the applied version reaches the expected one", "web1", 20 * time.Second, false},
		{"a host that is not in the output ends at the deadline and names itself", "db1", 300 * time.Millisecond, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), c.timeout)
			defer cancel()
			err := fakeTilism(t, status).WaitApplied(ctx, c.host)
			switch {
			case !c.wantErr && err != nil:
				t.Errorf("WaitApplied returned %v, want nil", err)
			case c.wantErr && (!errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), c.host)):
				t.Errorf("WaitApplied returned %v, want an error that names %s and wraps the deadline", err, c.host)
			}
		})
	}
}

// Every row's status line has equal versions, so the exit and the look lines alone decide.
func TestWaitAppliedCountsOnlyWhatStatusCountsAsApplied(t *testing.T) {
	skipWithoutPTY(t)
	const line = `echo "web1: applied version 3, expected 3, reported 1s ago, pin first-use"; `
	for _, c := range []struct {
		name   string
		script string
		want   bool
	}{
		{"exit 0", line + `exit 0`, true},
		{"exit 3 with a look line under another host only", line + `echo "  web10: not reporting since 2026-11-18T22:01:05Z"; exit 3`, true},
		{"exit 3 with a look line for a pin that nothing vouches for", line + `echo "  web1: the pin is first-use, so nothing confirms its key, and it does not count as applied."; exit 3`, false},
		{"exit 3 with a look line for another document at that version", line + `echo "  web1: runs another document at version 3 than the one that is expected"; exit 3`, false},
		{"an exit that is neither 0 nor 3", line + `exit 1`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			timeout := 500 * time.Millisecond
			if c.want {
				timeout = 20 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			err := fakeTilism(t, c.script).WaitApplied(ctx, "web1")
			switch {
			case c.want && err != nil:
				t.Errorf("WaitApplied returned %v, want nil", err)
			case !c.want && !errors.Is(err, context.DeadlineExceeded):
				t.Errorf("WaitApplied returned %v, want it to keep polling until the deadline", err)
			}
		})
	}
}

func procState(pid int) string {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	// The state is the field after the command name, which is in parentheses and may hold a space.
	_, after, ok := strings.Cut(string(stat), ") ")
	if !ok || after == "" {
		return ""
	}
	return after[:1]
}

func alive(pid int) bool {
	state := procState(pid)
	return state != "" && state != "Z"
}

// A group that cannot be killed fails the run, whatever the child's exit was, because a nonzero exit is a result that a test
// expects and would hide the process that the run leaves behind.
func TestRunFailsWhenTheGroupCannotBeKilled(t *testing.T) {
	skipWithoutPTY(t)
	errDenied := errors.New("operation not permitted")
	for _, c := range []struct{ name, script string }{
		{"the child exited 0", "exit 0"},
		{"the child exited 3", "exit 3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tl := fakeTilism(t, c.script)
			tl.killGroup = func(int, syscall.Signal) error { return errDenied }
			if _, err := tl.Run(t.Context(), nil); !errors.Is(err, errDenied) || !errors.Is(err, procgroup.ErrKill) {
				t.Errorf("Run returned %v, want an error that wraps the kill failure", err)
			}
		})
	}
}

func TestRunKillsAGrandchildInTheGroup(t *testing.T) {
	skipWithoutPTY(t)
	const leave = `trap '' HUP; sleep 10 & echo $! > "$HOME/pid"`
	for _, c := range []struct {
		name    string
		script  string
		timeout time.Duration
		wantErr bool
	}{
		{"the child exits and leaves it", leave, 20 * time.Second, false},
		{"the child still waits for it when ctx ends", leave + "; wait", 2 * time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tl := fakeTilism(t, c.script)
			ctx, cancel := context.WithTimeout(t.Context(), c.timeout)
			defer cancel()
			start := time.Now()
			res, err := tl.Run(ctx, nil)
			switch {
			case c.wantErr && !errors.Is(err, context.DeadlineExceeded):
				t.Fatalf("Run returned %v, want an error that wraps the deadline", err)
			case !c.wantErr && (err != nil || res.Exit != 0):
				t.Fatalf("Run = exit %d, %v, want a clean exit", res.Exit, err)
			}
			if took := time.Since(start); took > c.timeout+5*time.Second {
				t.Errorf("Run took %v, want it to end soon after ctx, though the grandchild sleeps for 10 s", took)
			}
			raw, err := os.ReadFile(filepath.Join(tl.home, "pid"))
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil || pid <= 1 {
				t.Fatalf("the script wrote the pid %q", raw)
			}
			for deadline := time.Now().Add(5 * time.Second); alive(pid); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the grandchild %d is still running after the run ended", pid)
				}
			}
		})
	}
}
