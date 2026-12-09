package coord

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
