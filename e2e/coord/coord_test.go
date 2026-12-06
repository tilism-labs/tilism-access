package coord

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/coord/coordfake"
	"github.com/tilism-labs/tilism-access/e2e/lab"
)

func TestCoordinatorFake(t *testing.T) { coordfake.RunIfAsked() }

const helper = "TestCoordinatorFake"

var fast = bounds{
	keyInit:    10 * time.Second,
	migrate:    10 * time.Second,
	serveReady: 10 * time.Second,
	servePoll:  20 * time.Millisecond,
	serveProbe: 200 * time.Millisecond,
	term:       3 * time.Second,
	kill:       3 * time.Second,
}

var loopback = netip.MustParseAddr("127.0.0.1")

const (
	migrateMarker = "migrate-marker-1f3a"
	appMarker     = "app-marker-9c4b"
)

func testDB() database {
	migrate, app := roleDSNs("127.0.0.1", migrateMarker, appMarker)
	return database{migrate: migrate, app: app, red: newRedactor(migrateMarker, appMarker)}
}

func fakeOptions(t *testing.T, mode string, env ...string) (Options, string) {
	t.Helper()
	// The default scratch directory is made in the working directory, which the build container mounts read-only.
	t.Chdir(t.TempDir())
	roles := filepath.Join(t.TempDir(), "roles.sql")
	if err := os.WriteFile(roles, []byte("CREATE ROLE tlmaccess_owner NOLOGIN;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	return Options{
		Binary:   coordfake.Binary(t, helper),
		RolesSQL: roles,
		Env:      append([]string{coordfake.EnvMode + "=" + mode, coordfake.EnvOut + "=" + out}, env...),
	}, out
}

func startFake(t *testing.T, o Options, b bounds) (*Coordinator, error) {
	t.Helper()
	return startOn(t, loopback, testDB(), o, b, pickPort)
}

// processGone is whether pid is no process, or a zombie that nobody has reaped.
func processGone(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	i := bytes.LastIndexByte(b, ')')
	return i >= 0 && i+2 < len(b) && b[i+2] == 'Z'
}

func expectGone(t *testing.T, what string, pids ...int) {
	t.Helper()
	for _, pid := range pids {
		for deadline := time.Now().Add(2 * time.Second); !processGone(pid) && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if !processGone(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("%s: process %d is still running", what, pid)
		}
	}
}

func readPids(t *testing.T, path string) []int {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatalf("the fake wrote no pid: %v", err)
	}
	var pids []int
	for _, f := range strings.Fields(string(b)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatalf("pid file %q: %v", b, err)
		}
		pids = append(pids, pid)
	}
	return pids
}

func TestStartRefusesWhatItCannotRun(t *testing.T) {
	notExecutable := filepath.Join(t.TempDir(), "coordinator")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o644); err != nil { //nolint:gosec // G306: the mode is what the row tests
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		change func(*Options)
		addr   netip.Addr
		want   string
	}{
		{"an empty Binary", func(o *Options) { o.Binary = "" }, loopback, "Options.Binary is empty"},
		{"a relative Binary", func(o *Options) { _ = os.Symlink(o.Binary, "coordinator"); o.Binary = "coordinator" }, loopback, "is not an absolute path"},
		{"a missing Binary", func(o *Options) { o.Binary = "/nonexistent/coordinator" }, loopback, "is not an executable file"},
		{"a Binary without an execute bit", func(o *Options) { o.Binary = notExecutable }, loopback, "is not an executable file"},
		{"an empty RolesSQL", func(o *Options) { o.RolesSQL = "" }, loopback, "Options.RolesSQL is empty"},
		{"a missing RolesSQL", func(o *Options) { o.RolesSQL = "/nonexistent/roles.sql" }, loopback, "is not a usable file"},
		{"an Env entry without =", func(o *Options) { o.Env = append(o.Env, "LOG_LEVEL") }, loopback, "is not KEY=value"},
		{"an Env entry that sets a DSN", func(o *Options) { o.Env = append(o.Env, "TLMACCESS_APP_DSN=x") }, loopback, "sets TLMACCESS_APP_DSN"},
		{"a relative Scratch", func(o *Options) { o.Scratch = "scratch" }, loopback, "is not an absolute path"},
		{"a ServeArgs entry without =", func(o *Options) { o.ServeArgs = []string{"--vendor-relay-key"} }, loopback, "is not 1 --name=value argument"},
		{"a ServeArgs entry that sets the starter's flag", func(o *Options) { o.ServeArgs = []string{"--kek=x"} }, loopback, "sets --kek"},
		{"the unspecified address", func(*Options) {}, netip.MustParseAddr("0.0.0.0"), "not 1 specific address"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, out := fakeOptions(t, "env")
			c.change(&o)
			cd, err := startOn(t, c.addr, testDB(), o, fast, pickPort)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("startOn = %v, %v; want an error that says %q", cd, err, c.want)
			}
			if _, statErr := os.Stat(out); statErr == nil {
				t.Error("the fake ran, and wrote its file")
			}
		})
	}
}

func TestStartNamesTheStepWhenTheCoordinatorDoesNotComeUp(t *testing.T) {
	short := fast
	short.serveReady = 3 * time.Second
	for _, c := range []struct {
		name, mode string
		bounds     bounds
		want       []string
		exited     bool
	}{
		{"migrate fails", "migrate-fail", fast, []string{"migrate failed", "exit status 2", "fake coordinator: stopping"}, false},
		{"serve exits first", "exit", fast, []string{"serve exited before it answered", "exit status 3"}, true},
		{"serve never answers", "silent", short, []string{"serve did not answer at https://127.0.0.1:", "within 3s"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, out := fakeOptions(t, c.mode)
			_, err := startFake(t, o, c.bounds)
			if err == nil {
				t.Fatal("startOn succeeded")
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q:\n%v", want, err)
				}
			}
			if errors.Is(err, errServeExited) != c.exited {
				t.Errorf("errors.Is(err, errServeExited) = %v, want %v:\n%v", !c.exited, c.exited, err)
			}
			if c.mode != "migrate-fail" {
				expectGone(t, c.name, readPids(t, out+".pid")...)
			}
		})
	}
}

// The coordinator's store refuses an app DSN without pool_max_conns, and Postgres refuses a migrate DSN with it.
func TestStartGivesServeAPoolSizeAndMigrateNone(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*database)
		want   string
	}{
		{"the production DSNs", func(*database) {}, ""},
		{"an app DSN without pool_max_conns", func(db *database) { db.app = setQuery(t, db.app, url.Values.Del) }, "the DSN sets no pool_max_conns"},
		{"a migrate DSN with pool_max_conns", func(db *database) {
			db.migrate = setQuery(t, db.migrate, func(q url.Values, k string) { q.Set(k, "8") })
		}, `unrecognized configuration parameter "pool_max_conns"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := fakeOptions(t, "serve")
			db := testDB()
			c.change(&db)
			_, err := startOn(t, loopback, db, o, fast, pickPort)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("startOn: %v", err)
			case c.want != "" && err == nil:
				t.Fatal("startOn succeeded")
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Errorf("the error does not say %q:\n%v", c.want, err)
			}
		})
	}
}

func setQuery(t *testing.T, dsn string, edit func(q url.Values, key string)) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	edit(q, "pool_max_conns")
	u.RawQuery = q.Encode()
	return u.String()
}

func TestStartPicksAnotherPortWhenTheFirstIsTaken(t *testing.T) {
	held, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	takenAddr, err := netip.ParseAddrPort(held.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	taken := int(takenAddr.Port())
	picks := []int{taken}
	pick := func(ctx context.Context, addr netip.Addr) (int, error) {
		if len(picks) > 0 {
			port := picks[0]
			picks = picks[1:]
			return port, nil
		}
		return pickPort(ctx, addr)
	}
	o, _ := fakeOptions(t, "serve")
	c, err := startOn(t, loopback, testDB(), o, fast, pick)
	if err != nil {
		t.Fatalf("startOn: %v", err)
	}
	if strings.HasSuffix(c.URL(), ":"+strconv.Itoa(taken)) {
		t.Errorf("the URL %s is on the port that was taken", c.URL())
	}
}

func TestStopEndsTheWholeProcessGroup(t *testing.T) {
	short := fast
	short.term = 300 * time.Millisecond
	// "orphan" is a serve that exits on SIGTERM and leaves a child that ignored it, which only the kill after the reap ends.
	for _, mode := range []string{"serve", "stubborn", "orphan"} {
		var pids []int
		t.Run(mode, func(t *testing.T) {
			o, out := fakeOptions(t, mode)
			if _, err := startFake(t, o, short); err != nil {
				t.Fatal(err)
			}
			pids = readPids(t, out+".pid")
			if mode != "serve" {
				pids = readPids(t, out)
			}
		})
		expectGone(t, mode, pids...)
	}
}

func TestTheCoordinatorGetsOnlyTheStartersEnvironment(t *testing.T) {
	t.Setenv("COORDFAKE_CANARY", "x")
	o, out := fakeOptions(t, "env", "LOG_LEVEL=debug")
	if _, err := startFake(t, o, fast); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		key, _, _ := strings.Cut(line, "=")
		got[key] = true
	}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "TLMACCESS_APP_DSN", "COORDFAKE_MODE", "LOG_LEVEL"} {
		if !got[key] {
			t.Errorf("serve's environment lacks %s", key)
		}
	}
	for _, key := range []string{"COORDFAKE_CANARY", "TLMACCESS_MIGRATE_DSN"} {
		if got[key] {
			t.Errorf("serve's environment holds %s", key)
		}
	}
}

func TestNoPasswordReachesAMessageOrTheLog(t *testing.T) {
	check := func(t *testing.T, what, text string) {
		t.Helper()
		for _, secret := range []string{migrateMarker, appMarker} {
			if strings.Contains(text, secret) {
				t.Errorf("%s holds %q:\n%s", what, secret, text)
			}
		}
		if !strings.Contains(text, "[redacted]") {
			t.Errorf("%s has nothing redacted, so the fake did not print a secret to test:\n%s", what, text)
		}
	}
	for _, mode := range []string{"migrate-fail", "exit"} {
		t.Run(mode+" error", func(t *testing.T) {
			o, _ := fakeOptions(t, mode)
			_, err := startFake(t, o, fast)
			if err == nil {
				t.Fatal("startOn succeeded")
			}
			check(t, "the error", err.Error())
		})
	}
	t.Run("log and Command error", func(t *testing.T) {
		o, _ := fakeOptions(t, "serve")
		c, err := startFake(t, o, fast)
		if err != nil {
			t.Fatal(err)
		}
		check(t, "Log()", c.Log())
		_, err = c.Command(t.Context(), "leak")
		if err == nil {
			t.Fatal("Command succeeded")
		}
		check(t, "the error of Command", err.Error())
	})
}

// psql prints the statement of a failed ALTER ROLE in its error context, so bootstrap's scrub is the only thing that keeps
// the role passwords out of its error.
func TestAFailedPostgresBootstrapNamesNoPasswordAndKeepsItsCause(t *testing.T) {
	pw, err := newPasswords()
	if err != nil {
		t.Fatal(err)
	}
	quoted := fmt.Errorf("the role bootstrap exited 3; last lines:\nERROR:  role does not exist\nLINE 1: ALTER ROLE tlmaccess_migrate PASSWORD '%s';\n"+
		"LINE 2: ALTER ROLE tlmaccess_app PASSWORD '%s'; (superuser %s): %w", pw.migrate, pw.app, pw.super, context.DeadlineExceeded)
	_, err = bootstrap("pg", pw, func(string, [2]string) (string, error) { return "", quoted })
	if err == nil {
		t.Fatal("bootstrap succeeded")
	}
	for _, secret := range []string{pw.super, pw.migrate, pw.app} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error holds a password: %s", err)
		}
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error %q does not wrap the cause of the failure", err)
	}
}

func TestCommandReturnsItsOutputAndRefusesOutputPastItsCap(t *testing.T) {
	for _, c := range []struct {
		mode string
		want string
	}{
		{"serve", "fake ran: tenant create\n"},
		{"flood", fmt.Sprintf("coord: tenant wrote more than the %d byte cap", commandOutputCap)},
	} {
		t.Run(c.mode, func(t *testing.T) {
			o, _ := fakeOptions(t, c.mode)
			cd, err := startFake(t, o, fast)
			if err != nil {
				t.Fatal(err)
			}
			out, err := cd.Command(t.Context(), "tenant", "create")
			switch {
			case strings.HasPrefix(c.want, "coord:"):
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("Command = %d bytes, %v; want an error that says %q", len(out), err, c.want)
				}
			case err != nil || string(out) != c.want:
				t.Errorf("Command = %q, %v; want %q", out, err, c.want)
			}
		})
	}
}

// A Command that its context ends is killed whole: the binary by the context, and the sleep that it started by the group
// kill after its exit.
func TestCommandEndedByItsContextLeavesNoProcessOfItsGroup(t *testing.T) {
	o, out := fakeOptions(t, "hang")
	cd, err := startFake(t, o, fast)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := cd.Command(ctx, "tenant", "create")
		done <- err
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil && bytes.HasSuffix(b, []byte("\n")) { //nolint:gosec // G304: the test's own file
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the fake wrote no pids")
		}
	}
	pids := readPids(t, out)
	cancel()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("Command = %v, want an error that says the context ended it", err)
	}
	expectGone(t, "the Command's group", pids...)
}

// It is run by the test below in a binary of its own, because a test that fails cannot be observed from inside, and
// does nothing in a normal run.
func TestStartWithAMissingBinary(t *testing.T) {
	if os.Getenv("COORD_RERUN") == "" {
		return
	}
	l, err := lab.New(fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	Start(t, l, Options{Binary: "/nonexistent/coordinator"})
	t.Log("Start returned")
}

func TestStartFailsTheTestAndNeverSkipsIt(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestStartWithAMissingBinary$", "-test.v") //nolint:gosec // G204: the test binary itself, run on 1 named test
	// GORACE: the race detector otherwise holds the child for 1 s at exit.
	cmd.Env = append(os.Environ(), "COORD_RERUN=1", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Errorf("the run exited without failing: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- FAIL: TestStartWithAMissingBinary")) || bytes.Contains(out, []byte("--- SKIP")) {
		t.Errorf("want a FAIL and no SKIP:\n%s", out)
	}
	if bytes.Contains(out, []byte("Start returned")) {
		t.Errorf("Start returned:\n%s", out)
	}
}

type scratchRun struct {
	perm, dir, wd string
	err           error
}

func startForScratch(t *testing.T, mode, scratch string) scratchRun {
	t.Helper()
	r := scratchRun{wd: t.TempDir()}
	t.Run("start", func(t *testing.T) {
		o, out := fakeOptions(t, mode)
		t.Chdir(r.wd)
		o.Scratch = scratch
		_, r.err = startFake(t, o, fast)
		b, err := os.ReadFile(out + ".scratch") //nolint:gosec // G304: the test's own file
		if err != nil {
			t.Fatalf("serve recorded no --scratch: %v", err)
		}
		r.perm, r.dir, _ = strings.Cut(strings.TrimSpace(string(b)), " ")
	})
	return r
}

func TestServeGetsTheCallersServeArgs(t *testing.T) {
	const key = "ssh-ed25519 AAAAthe-fake-reads-no-key"
	o, out := fakeOptions(t, "serve")
	o.ServeArgs = []string{"--vendor-relay-key=" + key}
	if _, err := startFake(t, o, fast); err != nil {
		t.Fatalf("startOn: %v", err)
	}
	b, err := os.ReadFile(out + ".vendor") //nolint:gosec // G304: the test's own file
	if err != nil || strings.TrimSpace(string(b)) != key {
		t.Errorf("serve got --vendor-relay-key %q (%v), want %q", b, err, key)
	}
}

func TestServeGetsTheGivenScratchDirectoryAndTheCallerKeepsIt(t *testing.T) {
	given := t.TempDir()
	r := startForScratch(t, "serve", given)
	if r.err != nil {
		t.Fatalf("startOn: %v", r.err)
	}
	if r.dir != given {
		t.Errorf("serve got --scratch %q, want the given %q", r.dir, given)
	}
	if _, err := os.Stat(given); err != nil {
		t.Errorf("the starter removed the caller's directory: %v", err)
	}
}

func TestTheDefaultScratchDirectoryIsPrivateInTheWorkingDirectoryAndGoneAfterTheTest(t *testing.T) {
	for _, c := range []struct {
		name, mode string
		wantErr    bool
	}{
		{"a start that succeeds", "serve", false},
		{"a start that fails", "exit", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := startForScratch(t, c.mode, "")
			if (r.err != nil) != c.wantErr {
				t.Fatalf("startOn = %v, want an error: %v", r.err, c.wantErr)
			}
			if filepath.Dir(r.dir) != r.wd {
				t.Errorf("serve got --scratch %q, want a directory in the working directory %q", r.dir, r.wd)
			}
			if r.perm != "0700" {
				t.Errorf("the default directory has mode %s, want 0700", r.perm)
			}
			if _, err := os.Stat(r.dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the default directory is still there after the test: %v", err)
			}
		})
	}
}

// An ancestor that others can write, as /tmp is, is what the coordinator refuses. The fake refuses it through
// pkg/sshsig, so the message is the real one.
func TestTheCoordinatorsRefusalOfAnUnsafeScratchDirectoryReachesTheError(t *testing.T) {
	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil { //nolint:gosec // G302: an ancestor that others can write is the case
		t.Fatal(err)
	}
	scratch := filepath.Join(open, "scratch")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	r := startForScratch(t, "scratch-refused", scratch)
	for _, want := range []string{"serve exited before it answered", "an ancestor of the scratch directory", "can be written by its group or by others"} {
		if r.err == nil || !strings.Contains(r.err.Error(), want) {
			t.Errorf("startOn = %v, want an error that says %q", r.err, want)
		}
	}
}
