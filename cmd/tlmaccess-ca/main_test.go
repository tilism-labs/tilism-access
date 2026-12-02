package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/internal/version"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var noActions = actions{
	serve: func(context.Context, string, *slog.Logger) error {
		panic("serve ran for a command line that is not serving")
	},
	initCA: func(context.Context, string, io.Reader, io.Writer) error {
		panic("--init ran for a command line that is not --init")
	},
	keys: func(context.Context, io.Reader, io.Writer) error {
		panic("--keys ran for a command line that is not --keys")
	},
	keygen: func(context.Context, io.Writer) error {
		panic("--keygen ran for a command line that is not --keygen")
	},
	start: func(context.Context, io.Reader) error {
		panic("--start ran for a command line that is not --start")
	},
	stop: func(context.Context) error {
		panic("--stop ran for a command line that is not --stop")
	},
	uninstall: func(context.Context, cahost.ApplyLock) error {
		panic("--uninstall ran for a command line that is not --uninstall")
	},
	installed: func() (bool, error) {
		panic("--installed ran for a command line that is not --installed")
	},
}

func TestACommandLineThatIsWrongExitsTwoAndRunsNoMode(t *testing.T) {
	for _, row := range []struct {
		name string
		args []string
	}{
		{"no config", nil},
		{"a positional argument", []string{"--config", "c.json", "apply"}},
		{"an unknown flag", []string{"--no-such-flag"}},
		{"2 modes", []string{"--start", "--stop"}},
		{"--init with no config", []string{"--init"}},
		{"--start with a config", []string{"--start", "--config", "/etc/c.json"}},
		{"--keys with a config", []string{"--keys", "--config", "/etc/c.json"}},
		{"--install, which is gone", []string{"--install"}},
		{"--apply-holds-lock without --uninstall", []string{"--stop", "--apply-holds-lock"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(t.Context(), row.args, streams{stdout: &out, stderr: &errOut}, noActions); code != 2 {
				t.Errorf("exited %d, want 2", code)
			}
		})
	}
}

func TestARelativeConfigPathIsRefusedWithOneLineAndExitOne(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(t.Context(), []string{"--config", "c.json"}, streams{stdout: &out, stderr: &errOut}, noActions)
	if lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n"); code != 1 || len(lines) != 1 || !strings.Contains(lines[0], `"c.json"`) {
		t.Errorf("exited %d with stderr %q; want 1 and 1 line that names the path", code, errOut.String())
	}
}

func TestRunLogsTheBuildFirstAndOneLineWhyItStops(t *testing.T) {
	for _, row := range []struct {
		name  string
		err   error
		code  int
		lines int
	}{
		{"a clean stop", nil, 0, 1},
		{"a follower that refuses its chain", fmt.Errorf("ca: advance the policy: %w", policydoc.ErrChain), 1, 2},
		{"a seed that no served head passes", fmt.Errorf("the anchor: %w: %w", cacmd.ErrNoFirstHead, policydoc.ErrChain), cahost.ExitNoFirstHead, 2},
		{"a start that is refused, with a newline in its error", errors.New("state_dir: has mode 0777,\nwhich lets others change it"), 1, 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			act := noActions
			act.serve = func(context.Context, string, *slog.Logger) error { return row.err }
			code := run(t.Context(), []string{"--config", "/etc/c.json"}, streams{stdout: &out, stderr: &errOut}, act)
			lines := strings.Split(strings.TrimSuffix(errOut.String(), "\n"), "\n")
			if code != row.code || len(lines) != row.lines {
				t.Fatalf("exited %d with %d lines of stderr; want %d and %d:\n%s", code, len(lines), row.code, row.lines, errOut.String())
			}
			var start, stop map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &start); err != nil || start["build"] != version.BuildID() {
				t.Errorf("first line %q is not JSON with the build ID %q (%v)", lines[0], version.BuildID(), err)
			}
			if row.lines == 2 {
				if err := json.Unmarshal([]byte(lines[1]), &stop); err != nil || stop["level"] != "ERROR" || stop["error"] != row.err.Error() {
					t.Errorf("second line %q is not an error line that names %q (%v)", lines[1], row.err, err)
				}
			}
		})
	}
}

func TestEachOneShotModeEndsWithTheExitCodeOfItsRefusalAndOneLineOfStderr(t *testing.T) {
	for _, row := range []struct {
		name string
		args []string
		err  error
		code int
	}{
		{"--init that works", []string{"--init", "--config", "/etc/c.json"}, nil, 0},
		{"--init that is refused", []string{"--init", "--config", "/etc/c.json"}, policydoc.ErrChain, 1},
		{"--keys over a key that the TPM refuses", []string{"--keys"}, fmt.Errorf("cakey: %w", tpmkey.ErrLoad), 6},
		{"--keygen that works", []string{"--keygen"}, nil, 0},
		{"--keygen on another platform", []string{"--keygen"}, fmt.Errorf("cahost: %w", cahost.ErrPlatform), 4},
		{"--keygen over a login account", []string{"--keygen"}, fmt.Errorf("cahost: %w", cahost.ErrUserTaken), 5},
		{"--keygen whose TPM fails", []string{"--keygen"}, fmt.Errorf("cahost: %w", cahost.ErrTPMKeygen), 7},
		{"--start on a machine with no TPM", []string{"--start"}, fmt.Errorf("cahost: %w", cahost.ErrNoTPM), 3},
		{"--start over a lost key", []string{"--start"}, fmt.Errorf("cahost: %w", cahost.ErrKeyLost), 6},
		{"--start that fails otherwise", []string{"--start"}, errors.New("systemctl:\nexit status 1"), 1},
		{"--stop that works", []string{"--stop"}, nil, 0},
		{"--uninstall that fails", []string{"--uninstall"}, errors.New("userdel: busy"), 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			act := noActions
			act.initCA = func(context.Context, string, io.Reader, io.Writer) error { return row.err }
			act.keys = func(context.Context, io.Reader, io.Writer) error { return row.err }
			act.keygen = func(context.Context, io.Writer) error { return row.err }
			act.start = func(context.Context, io.Reader) error { return row.err }
			act.stop = func(context.Context) error { return row.err }
			act.uninstall = func(context.Context, cahost.ApplyLock) error { return row.err }
			code := run(t.Context(), row.args, streams{stdout: &out, stderr: &errOut}, act)
			wantLines := 1
			if row.err == nil {
				wantLines = 0
			}
			if lines := strings.Count(errOut.String(), "\n"); code != row.code || lines != wantLines {
				t.Errorf("exited %d with stderr %q; want %d and %d lines", code, errOut.String(), row.code, wantLines)
			}
		})
	}
}

func TestTheUninstallTakesApplysLockUnlessApplySaysItHoldsIt(t *testing.T) {
	for args, want := range map[string]cahost.ApplyLock{
		"--uninstall":                    cahost.TakeApplyLock,
		"--uninstall --apply-holds-lock": cahost.ApplyHoldsLock,
	} {
		var got []cahost.ApplyLock
		act := noActions
		act.uninstall = func(_ context.Context, held cahost.ApplyLock) error { got = append(got, held); return nil }
		if code := run(t.Context(), strings.Fields(args), streams{stdout: io.Discard, stderr: io.Discard}, act); code != 0 || len(got) != 1 || got[0] != want {
			t.Errorf("%s exited %d and ran the uninstall with %v, want 0 and [%v]", args, code, got, want)
		}
	}
}

func TestInstalledSaysWhetherACAIsHereByItsExitCodeAndNothingOnStderrWhenItWorks(t *testing.T) {
	for _, row := range []struct {
		name      string
		found     bool
		err       error
		code      int
		wantLines int
	}{
		{"a CA is here", true, nil, 0, 0},
		{"no CA is here", false, nil, cahost.ExitNotInstalled, 0},
		{"the layout cannot be read", false, errors.New("calayout: permission denied"), 1, 1},
		{"an error whose kind has the code of no CA here", false, cahost.ErrNoTPM, 1, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			act := noActions
			act.installed = func() (bool, error) { return row.found, row.err }
			code := run(t.Context(), []string{"--installed"}, streams{stdout: &out, stderr: &errOut}, act)
			if lines := strings.Count(errOut.String(), "\n"); code != row.code || lines != row.wantLines || out.Len() != 0 {
				t.Errorf("exited %d with stdout %q and stderr %q; want %d, no stdout and %d lines", code, out.String(), errOut.String(), row.code, row.wantLines)
			}
		})
	}
}

func TestEachRootModeRefusesAnyoneButRootBeforeItReadsAnything(t *testing.T) {
	act := machineActions(1000)
	stdin := strings.NewReader(`{"tenant":"x"}`)
	if err := act.start(t.Context(), stdin); !errors.Is(err, errNotRoot) || stdin.Len() != len(`{"tenant":"x"}`) {
		t.Errorf("--start as uid 1000 = %v, with %d bytes of stdin left; want errNotRoot and all of it", err, stdin.Len())
	}
	_, installedErr := act.installed()
	for mode, err := range map[string]error{
		"--keygen": act.keygen(t.Context(), io.Discard), "--stop": act.stop(t.Context()), "--uninstall": act.uninstall(t.Context(), cahost.TakeApplyLock),
		"--installed": installedErr,
	} {
		if !errors.Is(err, errNotRoot) {
			t.Errorf("%s as uid 1000 = %v, want errNotRoot", mode, err)
		}
	}
}
