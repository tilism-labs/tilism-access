//go:build unix

package cmd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
)

const (
	reloadLog = "run \"systemctl\" \"daemon-reload\"\n  deadline false\n"
	armLog    = "run \"systemctl\" \"enable\" \"--now\" \"tlmaccess-apply.path\"\n  deadline false\n" +
		"run \"systemctl\" \"enable\" \"--now\" \"tlmaccess-apply.timer\"\n  deadline false\n" +
		"run \"systemctl\" \"start\" \"tlmaccess-apply.service\"\n  deadline false\n"
)

func unitRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.systemd = true
	r.fake.Subst = [][2]string{{r.unitDir, "$UNITS"}}
	r.fake.Rewrite = []runnertest.Rewrite{{Re: regexp.MustCompile(`(?m)\n    \|[^\n]*`), To: ""}}
	return r
}

func installUnitsRuns(t *testing.T, r *rig) (log, out string) {
	t.Helper()
	r.fake.Reset()
	if code := r.run("", "install-units"); code != exitOK {
		t.Fatalf("install-units exited %d: %s", code, r.errOut.String())
	}
	return r.fake.Log(), r.out.String()
}

func TestInstallUnitsTwiceChangesNothing(t *testing.T) {
	r := unitRig(t)
	log, out := installUnitsRuns(t, r)
	runnertest.Golden(t, "install-units", log)
	const all = `{"changed":["tlmaccess-apply.path","tlmaccess-apply.service","tlmaccess-apply.timer","tlmaccess-ca.service","tlmaccess-syncd.service"],"v":1}` + "\n"
	if out != all {
		t.Errorf("the first run printed %q, want %q", out, all)
	}

	if log, out := installUnitsRuns(t, r); log != reloadLog+armLog || out != `{"changed":[],"v":1}`+"\n" {
		t.Errorf("the second run logged and printed\n%s%q\nwant no write, and the reload and the arming:\n%s", log, out, reloadLog+armLog)
	}

	r.write(filepath.Join(r.unitDir, "tlmaccess-apply.timer"), "[Timer]\n")
	want := "write $UNITS/tlmaccess-apply.timer 0644\n" + reloadLog + armLog
	if log, out := installUnitsRuns(t, r); log != want || out != `{"changed":["tlmaccess-apply.timer"],"v":1}`+"\n" {
		t.Errorf("the run after 1 unit was edited logged and printed\n%s%q\nwant only that write:\n%s", log, out, want)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestInstallUnitsRefusals(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(*rig)
		args  []string
		code  int
	}{
		{"a host whose init is not systemd", func(r *rig) { r.systemd = false }, nil, exitFail},
		{"a platform with no unit directory", func(r *rig) { r.unitDir = "" }, nil, exitFail},
		{"a path argument, which no verb takes", func(*rig) {}, []string{"/etc/systemd/system"}, exitUsage},
		{"a directory at a unit path", func(r *rig) { r.mkdir(filepath.Join(r.unitDir, "tlmaccess-syncd.service"), 0o755) }, nil, exitFail},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := unitRig(t)
			dir := r.unitDir
			c.setup(r)
			before := dirNames(t, dir)
			if code := r.run("", append([]string{"install-units"}, c.args...)...); code != c.code || r.fake.Log() != "" || r.out.Len() != 0 {
				t.Errorf("exited %d printing %q having logged %q; want %d with nothing written or run", code, r.out.String(), r.fake.Log(), c.code)
			}
			if after := dirNames(t, dir); !slices.Equal(after, before) {
				t.Errorf("the unit directory holds %v, want it as it was: %v", after, before)
			}
		})
	}
}

func TestInstallUnitsCoversEveryEmbeddedUnit(t *testing.T) {
	r := unitRig(t)
	installUnitsRuns(t, r)
	embedded, err := fs.ReadDir(r.units, ".")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range embedded {
		want = append(want, e.Name())
		raw, err := fs.ReadFile(r.units, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if got := r.read(filepath.Join(r.unitDir, e.Name())); got != string(raw) {
			t.Errorf("%s was installed as %q, want the bytes that the binary carries", e.Name(), got)
		}
	}
	if got := dirNames(t, r.unitDir); !slices.Equal(got, want) {
		t.Errorf("install-units left %v in the unit directory, want exactly %v", got, want)
	}
}

func TestInstallUnitsReloadsAgainWhenTheFirstRunsReloadFailed(t *testing.T) {
	r := unitRig(t)
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		if slices.Contains(c.Args, "daemon-reload") {
			return nil, runnertest.Exit{Code: 1}
		}
		return nil, nil
	}
	if code := r.run("", "install-units"); code != exitFail || r.out.Len() != 0 {
		t.Fatalf("the first run exited %d printing %q, want 1 with nothing printed", code, r.out.String())
	}

	r.fake.Script = nil
	if log, out := installUnitsRuns(t, r); log != reloadLog+armLog || out != `{"changed":[],"v":1}`+"\n" {
		t.Errorf("the rerun logged and printed\n%s%q\nwant no write, and the reload and the arming:\n%s", log, out, reloadLog+armLog)
	}
}

func TestInstallUnitsNamesTheJournalWhenTheFirstRunFails(t *testing.T) {
	r := unitRig(t)
	r.fake.Script = func(c runner.Cmd) ([]byte, error) {
		if slices.Contains(c.Args, "start") {
			return nil, runnertest.Exit{Code: 1}
		}
		return nil, nil
	}
	if code := r.run("", "install-units"); code != exitFail || !strings.Contains(r.errOut.String(), "journalctl -u tlmaccess-apply.service") {
		t.Errorf("exited %d with %q, want 1 naming the journal of apply's unit", code, r.errOut.String())
	}
}

func TestStaleUnitsRefusesALinkAtAUnitPath(t *testing.T) {
	r := unitRig(t)
	const name = "tlmaccess-apply.timer"
	raw, err := fs.ReadFile(r.units, name)
	if err != nil {
		t.Fatal(err)
	}
	r.write(filepath.Join(r.unitDir, "target"), string(raw))
	if err := os.Symlink("target", filepath.Join(r.unitDir, name)); err != nil {
		t.Fatal(err)
	}
	if stale, err := staleUnits(r.unitDir, r.units); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("staleUnits = %v, %v; want the refusal of a link (ELOOP)", stale, err)
	}
}
