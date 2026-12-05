package cmdtab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/signer"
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

const consoleMoveHeading = "`tilism console move URL --json [--recovery LABEL] [--recovery-key FILE] [--recovery-passphrase-file PATH] [--confirm-move HASH]`"

const spareLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJWEDTLDPBpZc8FO8vpSLSvl8BoK4CxXlSKJ5zH2k+Z1"

func runConsoleMove(ctx context.Context, run consoleMoveRun, args []string, flags map[string][]string) (int, string, error) {
	var out bytes.Buffer
	c := &Call{Stdout: &out, Stderr: io.Discard, Args: args, flags: flags}
	err := consoleMoveOver(run)(ctx, c)
	code := 0
	var exit *ExitError
	switch {
	case errors.As(err, &exit):
		code = exit.Code
	case err != nil:
		code = ExitFailed
	}
	return code, out.String(), err
}

func TestConsoleMoveJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, consoleMoveHeading)
	if len(examples) != 2 {
		t.Fatalf("the console move section holds %d json examples, want the confirm-move stop and the move", len(examples))
	}
	const from, to = "https://console.example.com", "https://console2.example.com"
	stop := publish.ConfirmMoveStop{Err: publish.ErrConfirmMove, Hash: "sha256:5f0b2a14a6c0b0b2b5d6e0f0d68e4b8f4e3f7d7c4b4f0a3a9b6c2e1d0c9b8a7f",
		Keys: []recovery.Key{{Kind: recovery.Admin, Line: spareLine, Name: "spare"}}}
	head := &keys.Head{Version: 8, Hash: "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658", Threshold: 1}
	tests := []struct {
		name    string
		moved   publish.ConsoleMoved
		err     error
		example int
		code    int
	}{
		{"the owner's yes is asked", publish.ConsoleMoved{From: from}, stop, 0, ExitFailed},
		{"the move is published", publish.ConsoleMoved{From: from, Published: head}, nil, 1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := func(context.Context, publish.ConsoleMoveArgs) (publish.ConsoleMoved, error) { return tc.moved, tc.err }
			code, out, _ := runConsoleMove(t.Context(), run, []string{to}, map[string][]string{"json": nil})
			if code != tc.code || out != examples[tc.example] {
				t.Errorf("console move --json exited %d with %q, want %d and %q", code, out, tc.code, examples[tc.example])
			}
		})
	}
}

const passPlaceholder = "PASS"

func placePassFiles(t *testing.T, values []string) []string {
	t.Helper()
	var paths []string
	for i, v := range values {
		if v != passPlaceholder {
			continue
		}
		path := filepath.Join(t.TempDir(), "passphrase")
		if err := os.WriteFile(path, []byte("the phone's recovery passphrase"), 0o600); err != nil {
			t.Fatal(err)
		}
		values[i] = path
		paths = append(paths, path)
	}
	return paths
}

func wantPassFilesGone(t *testing.T, paths []string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the passphrase file %s: %v, want it removed", path, err)
		}
	}
}

func TestConsoleMoveHoldsItsCommandLineToStep1(t *testing.T) {
	const url = "https://console2.example.com"
	hash := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name   string
		args   []string
		flags  map[string][]string
		inCall bool
		says   string
	}{
		{"no URL", nil, map[string][]string{}, false, "takes 1 URL"},
		{"a URL outside the 1 spelling of a console_url", []string{"https://Console.example.com"}, map[string][]string{}, false, "console_url"},
		{"--confirm-move without --json", []string{url}, map[string][]string{"confirm-move": {hash}}, false, "flag of console move --json"},
		{"--confirm-move that is no hash", []string{url}, map[string][]string{"json": nil, "confirm-move": {"yes"}}, false, "sha256:"},
		{"the terminal's form in a call", []string{url}, map[string][]string{}, true, "runs only console move --json"},
		{"--recovery-passphrase-file outside a call", []string{url},
			map[string][]string{"json": nil, "recovery-key": {"/k"}, "recovery-passphrase-file": {"/p"}}, false, "only in a call"},
		{"--recovery-key without its passphrase file in a call", []string{url},
			map[string][]string{"json": nil, "recovery-key": {"/k"}}, true, "come together"},
		{"a bad URL in a call that passes a passphrase file", []string{"https://Console.example.com"},
			map[string][]string{"json": nil, "recovery-key": {"/k"}, "recovery-passphrase-file": {passPlaceholder}}, true, "console_url"},
		{"a call with neither --recovery nor --recovery-key", []string{url},
			map[string][]string{"json": nil}, true, "takes --recovery-key FILE and --recovery-passphrase-file PATH"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			passFiles := placePassFiles(t, tc.flags["recovery-passphrase-file"])
			defer wantPassFilesGone(t, passFiles)
			ran := false
			run := func(context.Context, publish.ConsoleMoveArgs) (publish.ConsoleMoved, error) {
				ran = true
				return publish.ConsoleMoved{}, nil
			}
			ctx := t.Context()
			if tc.inCall {
				ctx = signer.WithCallbacks(ctx, nil, nil)
			}
			code, out, err := runConsoleMove(ctx, run, tc.args, tc.flags)
			if code != ExitUsage || ran || out != "" || err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("console move exited %d with %v and %q, and ran: %v, want exit 2 saying %q before the move", code, err, out, ran, tc.says)
			}
		})
	}
}

func TestConsoleMoveInACallHandsTheMoveTheRecoveryKeyWithItsPassphrase(t *testing.T) {
	passFile := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(passFile, []byte("the phone's recovery passphrase"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got keys.RecoveryChoice
	run := func(_ context.Context, a publish.ConsoleMoveArgs) (publish.ConsoleMoved, error) {
		got = a.Recovery
		if _, err := os.Lstat(passFile); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the passphrase file at the move: %v, want it removed", err)
		}
		return publish.ConsoleMoved{}, nil
	}
	flags := map[string][]string{"json": nil, "recovery-key": {filepath.Join(t.TempDir(), "recovery-1")}, "recovery-passphrase-file": {passFile}}
	if code, _, err := runConsoleMove(signer.WithCallbacks(t.Context(), nil, nil), run, []string{"https://console2.example.com"}, flags); code != 0 {
		t.Fatalf("console move --json in a call exited %d with %v, want 0", code, err)
	}
	if !got.Call.Given() || got.File != "" {
		t.Errorf("the move's choice holds a call key: %v and the file %q, want the call key alone", got.Call.Given(), got.File)
	}
}
