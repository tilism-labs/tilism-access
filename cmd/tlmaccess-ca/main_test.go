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
	install: func(context.Context, io.Reader, io.Writer) error {
		panic("--install ran for a command line that is not --install")
	},
	uninstall: func(context.Context) error {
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
		{"2 modes", []string{"--install", "--uninstall"}},
		{"--init with no config", []string{"--init"}},
		{"--install with a config", []string{"--install", "--config", "/etc/c.json"}},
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
		{"--init over a key that the TPM refuses", []string{"--init", "--config", "/etc/c.json"}, fmt.Errorf("cakey: %w", tpmkey.ErrLoad), 6},
		{"--install that works", []string{"--install"}, nil, 0},
		{"--install on a machine with no TPM", []string{"--install"}, fmt.Errorf("cahost: %w", cahost.ErrNoTPM), 3},
		{"--install on another platform", []string{"--install"}, fmt.Errorf("cahost: %w", cahost.ErrPlatform), 4},
		{"--install over a login account", []string{"--install"}, fmt.Errorf("cahost: %w", cahost.ErrUserTaken), 5},
		{"--install over a lost key", []string{"--install"}, fmt.Errorf("cahost: %w", cahost.ErrKeyLost), 6},
		{"--install that fails otherwise", []string{"--install"}, errors.New("useradd:\nexit status 1"), 1},
		{"--uninstall that works", []string{"--uninstall"}, nil, 0},
		{"--uninstall that fails", []string{"--uninstall"}, errors.New("userdel: busy"), 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			act := noActions
			act.initCA = func(context.Context, string, io.Reader, io.Writer) error { return row.err }
			act.install = func(context.Context, io.Reader, io.Writer) error { return row.err }
			act.uninstall = func(context.Context) error { return row.err }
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

func TestInstallAndUninstallRefuseAnyoneButRootBeforeTheyReadAnything(t *testing.T) {
	stdin := strings.NewReader(`{"tenant":"x"}`)
	if err := install(t.Context(), 1000, stdin, io.Discard); !errors.Is(err, errNotRoot) || stdin.Len() != len(`{"tenant":"x"}`) {
		t.Errorf("install as uid 1000 = %v, with %d bytes of stdin left; want errNotRoot and all of it", err, stdin.Len())
	}
	if err := uninstall(t.Context(), 1000); !errors.Is(err, errNotRoot) {
		t.Errorf("uninstall as uid 1000 = %v, want errNotRoot", err)
	}
	if _, err := installed(1000); !errors.Is(err, errNotRoot) {
		t.Errorf("installed as uid 1000 = %v, want errNotRoot", err)
	}
}
