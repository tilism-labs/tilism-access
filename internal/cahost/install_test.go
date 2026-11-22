package cahost

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/cacmd"
	"github.com/tilism-labs/tilism-access/internal/cahost/calayout"
)

var custodies = []string{cacmd.CustodyFile, cacmd.CustodyTPM}

func newT0World(t *testing.T) *world {
	t.Helper()
	return newWorld(t, t.TempDir(), os.Geteuid(), os.Getegid(), true)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestInstallRunsItsStepsInOrderAndReturnsTheKeysOnlyWhenAllPassed(t *testing.T) {
	for _, custody := range custodies {
		t.Run(custody, func(t *testing.T) {
			w := newT0World(t)
			keys, err := w.install(custody)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"useradd", "init", "systemctl daemon-reload", "systemctl enable", "systemctl restart"}
			if custody == cacmd.CustodyTPM {
				want = slices.Insert(want, 1, "usermod")
			}
			if !slices.Equal(w.calls, want) {
				t.Errorf("ran %v, want %v", w.calls, want)
			}
			for label, presence := range map[string]string{
				"useradd": "", "init": "state staged", "systemctl daemon-reload": "state config unit",
			} {
				if w.seen[label] != presence {
					t.Errorf("at %s the layout held %q, want %q", label, w.seen[label], presence)
				}
			}
			if keys != w.printed {
				t.Error("the keys that came back are not the ones that --init printed")
			}
			w.checkCAAccepts(custody)
		})
	}
}

func TestInstallStopsAtEachFailedStepAndARerunConverges(t *testing.T) {
	for _, row := range []struct {
		name   string
		only   string
		break_ func(w *world) (repair func())
	}{
		{"useradd fails", "", failing("useradd")},
		{"usermod fails", cacmd.CustodyTPM, failing("usermod")},
		{"the state directory is a file", "", blocking(func(w *world) string { return w.l.StateDir })},
		{"the config directory is a file", "", blocking(func(w *world) string { return w.l.ConfigDir })},
		{"--init fails", "", failing("init")},
		{"--init prints no key line", "", func(w *world) func() {
			w.silent = true
			return func() { w.silent = false }
		}},
		{"the config's place is a directory", "", func(w *world) func() {
			must(t, os.MkdirAll(w.l.ConfigFile(), 0o750))
			return func() { must(t, os.Remove(w.l.ConfigFile())) }
		}},
		{"systemctl daemon-reload fails", "", failing("systemctl daemon-reload")},
		{"systemctl enable fails", "", failing("systemctl enable")},
		{"systemctl restart fails", "", failing("systemctl restart")},
	} {
		for _, custody := range custodies {
			if row.only != "" && row.only != custody {
				continue
			}
			t.Run(row.name+" under "+custody, func(t *testing.T) {
				w := newT0World(t)
				repair := row.break_(w)
				if keys, err := w.install(custody); err == nil || keys != (Result{}) {
					t.Fatalf("Install = %q, %v; want an error and no key", keys, err)
				}
				made, before := w.printed, w.keyBytes()
				repair()
				keys, err := w.install(custody)
				if err != nil {
					t.Fatalf("the second Install: %v", err)
				}
				if made != (Result{}) && (keys != made || !maps.Equal(w.keyBytes(), before)) {
					t.Error("the second Install made other keys than the first")
				}
				w.checkCAAccepts(custody)
			})
		}
	}
}

func failing(label string) func(w *world) func() {
	return func(w *world) func() {
		w.fail[label] = errBoom
		return func() { delete(w.fail, label) }
	}
}

func blocking(path func(w *world) string) func(w *world) func() {
	return func(w *world) func() {
		p := path(w)
		w.write(p, "in the way", 0o600)
		return func() { must(w.t, os.Remove(p)) }
	}
}

func TestInstallRefusesAnExistingUserThatIsNotOursToUse(t *testing.T) {
	for _, row := range []struct {
		name   string
		uid    func(w *world) int
		shell  string
		shared bool
		ok     bool
	}{
		{"a service account", func(w *world) int { return w.uid }, "/usr/sbin/nologin", false, true},
		{"a service account whose shell is /usr/bin/false", func(w *world) int { return w.uid }, "/usr/bin/false", false, true},
		{"a uid in the regular range", func(w *world) int { return w.uid + 5 }, "/usr/sbin/nologin", false, false},
		{"a login shell", func(w *world) int { return w.uid }, "/bin/bash", false, false},
		{"no shell", func(w *world) int { return w.uid }, "", false, false},
		{"root", func(*world) int { return 0 }, "/usr/sbin/nologin", false, false},
		{"a uid that another account has", func(w *world) int { return w.uid }, "/usr/sbin/nologin", true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			if row.shared {
				w.append(w.l.Passwd, fmt.Sprintf("www-data:x:%d:%d::/var/www:/usr/sbin/nologin\n", row.uid(w), w.gid))
			}
			w.append(w.l.Passwd, fmtAccount(row.uid(w), w.gid, row.shell))
			_, err := w.install(cacmd.CustodyFile)
			if (err == nil) != row.ok || (!row.ok && (!errors.Is(err, ErrUserTaken) || w.presence() != "")) {
				t.Errorf("Install = %v, and the layout holds %q; want ok %v, and for a refusal ErrUserTaken and nothing written", err, w.presence(), row.ok)
			}
			if row.ok && slices.Contains(w.calls, "useradd") {
				t.Error("Install made an account that was there")
			}
		})
	}
}

func TestInstallRefusesWhatItCanSeeBeforeItWritesAnything(t *testing.T) {
	for _, row := range []struct {
		name    string
		custody string
		set     func(w *world, s *Spec)
		want    error
	}{
		{"TPM custody with no tss group", cacmd.CustodyTPM, func(w *world, _ *Spec) {
			w.write(w.l.Group, "root:x:0:\n", 0o644)
		}, ErrNoTPM},
		{"TPM custody with no TPM device", cacmd.CustodyTPM, func(w *world, _ *Spec) {
			must(t, os.Remove(w.l.TPMDevice))
		}, ErrNoTPM},
		{"a machine that systemd does not run", cacmd.CustodyFile, func(w *world, _ *Spec) {
			must(t, os.Remove(w.l.SystemdRun))
		}, ErrPlatform},
		{"a machine with no CA binary", cacmd.CustodyFile, func(w *world, _ *Spec) {
			must(t, os.Remove(w.l.Binary))
		}, ErrPlatform},
		{"a tenant that is no lower-case UUID", cacmd.CustodyFile, func(_ *world, s *Spec) { s.Tenant = "Acme" }, nil},
		{"an anchor that no quorum can meet", cacmd.CustodyFile, func(_ *world, s *Spec) { s.Anchor.Threshold = 0 }, nil},
		{"a path of the layout with a space", cacmd.CustodyFile, func(w *world, s *Spec) {
			s.Layout.StateDir = w.l.StateDir + " x"
		}, errLayout},
		{"the machine's default layout, which has no TPM device, under TPM custody", cacmd.CustodyTPM, func(_ *world, s *Spec) {
			s.Layout = calayout.DefaultLayout()
		}, errLayout},
		{"a TPM device that would add a directive", cacmd.CustodyTPM, func(w *world, s *Spec) {
			s.Layout.TPMDevice = w.l.TPMDevice + "\nExecStartPre=/bin/x"
		}, errLayout},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			s := w.spec(row.custody)
			row.set(w, &s)
			keys, err := Install(t.Context(), s)
			if err == nil || (row.want != nil && !errors.Is(err, row.want)) || keys != (Result{}) {
				t.Errorf("Install = %q, %v; want a refusal %v", keys, err, row.want)
			}
			if installed, _ := Installed(w.target()); len(w.calls) != 0 || installed || w.presence() != "" {
				t.Errorf("the refusal ran %v and left the layout %q", w.calls, w.presence())
			}
		})
	}
}

func TestInstallNeverMakesAKeyAgainWhenTheConfigIsInPlaceAndAKeyIsGone(t *testing.T) {
	for _, gone := range []func(w *world) string{func(w *world) string { return w.l.CAKeyFile() }, func(w *world) string { return w.l.RelayKeyFile() }} {
		w := newT0World(t)
		if _, err := w.install(cacmd.CustodyFile); err != nil {
			t.Fatal(err)
		}
		path := gone(w)
		must(t, os.Remove(path))
		w.calls = nil
		_, err := w.install(cacmd.CustodyFile)
		if _, statErr := os.Lstat(path); !errors.Is(err, ErrKeyLost) || !errors.Is(statErr, os.ErrNotExist) || len(w.calls) != 0 ||
			!strings.Contains(err.Error(), "tilism ca uninstall SERVER") || !strings.Contains(err.Error(), "tilism ca host SERVER") {
			t.Errorf("without %s, Install = %v (stat %v) after running %v; want ErrKeyLost that names both commands, and no key made",
				filepath.Base(path), err, statErr, w.calls)
		}
	}
}

func TestInstallReadsAnInitThatExitsWithTheLostKeyCodeAsALostKey(t *testing.T) {
	for _, row := range []struct {
		name string
		code int
		lost bool
	}{
		{"the lost-key code", ExitKeyLost, true},
		{"another code", 1, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			w.fail["init"] = exitError(t, row.code)
			if _, err := w.install(cacmd.CustodyFile); err == nil || errors.Is(err, ErrKeyLost) != row.lost {
				t.Errorf("Install = %v; want a failure that is a lost key: %v", err, row.lost)
			}
		})
	}
}

func TestInstalledIsTrueForAnyPartOfTheLayout(t *testing.T) {
	file := func(path func(w *world) string) func(w *world) {
		return func(w *world) {
			p := path(w)
			must(t, os.MkdirAll(filepath.Dir(p), 0o750))
			w.write(p, "x", 0o600)
		}
	}
	for _, row := range []struct {
		name  string
		setup func(w *world)
		want  bool
	}{
		{"nothing", func(*world) {}, false},
		{"the state directory", file(func(w *world) string { return w.l.StateDir }), true},
		{"the config", file(func(w *world) string { return w.l.ConfigFile() }), true},
		{"the unit", file(func(w *world) string { return w.l.UnitFile() }), true},
		{"the user", func(w *world) { w.append(w.l.Passwd, fmtAccount(w.uid, w.gid, "/usr/sbin/nologin")) }, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			row.setup(w)
			if got, err := Installed(w.target()); got != row.want || err != nil {
				t.Errorf("Installed = %v, %v; want %v", got, err, row.want)
			}
		})
	}
}

func TestReadSpecRefusesWhatItDoesNotKnow(t *testing.T) {
	const good = `{"coordinator_url":"https://c.example","coordinator_pin":"sha256:aa","tenant":"` + tenant + `","custody":"file","anchor":{"Keys":[],"Threshold":1}}`
	for _, row := range []struct {
		name, text string
		ok         bool
	}{
		{"a good spec", good, true},
		{"a field that it does not know", strings.Replace(good, "{", `{"extra":1,`, 1), false},
		{"a key twice", strings.Replace(good, `"tenant"`, `"tenant":"x","tenant"`, 1), false},
		{"data after the object", good + " {}", false},
		{"a layout in the json", strings.Replace(good, "{", `{"Layout":{},`, 1), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := ReadSpec(strings.NewReader(row.text)); (err == nil) != row.ok {
				t.Errorf("ReadSpec = %v, want ok %v", err, row.ok)
			}
		})
	}
}
