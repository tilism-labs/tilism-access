package cahost

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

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

func TestKeygenMakesThePairOnceUnderTheCustodyOfTheMachine(t *testing.T) {
	for _, row := range []struct {
		name    string
		tss     bool
		custody string
		calls   []string
	}{
		{"a machine with no tss group", false, hostreport.CustodyFile, []string{"useradd", "keys"}},
		{"a machine with a usable TPM", true, hostreport.CustodyTPM, []string{"useradd", "usermod", "keys"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t, t.TempDir(), os.Geteuid(), os.Getegid(), row.tss)
			first, err := w.keygen()
			if err != nil || first.Custody != row.custody || !slices.Equal(w.calls, row.calls) {
				t.Fatalf("Keygen = %v custody %q after %v, want custody %q after %v", err, first.Custody, w.calls, row.custody, row.calls)
			}
			before := w.keyBytes()
			w.calls = nil
			second, err := w.keygen()
			if err != nil || PairOf(second) != PairOf(first) || !maps.Equal(w.keyBytes(), before) || slices.Contains(w.calls, "useradd") {
				t.Errorf("the second Keygen = %v after %v, and the pair or its files changed", err, w.calls)
			}
		})
	}
}

func TestKeygenRefusesAMachineThatCantRunACAAndWritesNothing(t *testing.T) {
	for _, row := range []struct {
		name string
		set  func(w *world)
		want error
	}{
		{"a machine that systemd does not run", func(w *world) { must(t, os.Remove(w.l.SystemdRun)) }, ErrPlatform},
		{"a machine with no CA binary", func(w *world) { must(t, os.Remove(w.l.Binary)) }, ErrPlatform},
		{"a machine with no CA unit", func(w *world) { must(t, os.Remove(w.l.UnitFile())) }, ErrPlatform},
		{"a path of the layout with a space", func(w *world) { w.l.StateDir += " x" }, errLayout},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			row.set(w)
			if k, err := w.keygen(); !errors.Is(err, row.want) || k.Held() {
				t.Errorf("Keygen = %v, %v; want %v and no pair", k.Held(), err, row.want)
			}
			if len(w.calls) != 0 || w.presence() != "" {
				t.Errorf("the refusal ran %v and left the layout %q", w.calls, w.presence())
			}
		})
	}
}

func TestKeygenRefusesAnExistingUserThatIsNotOursToUse(t *testing.T) {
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
			w := newWorld(t, t.TempDir(), os.Geteuid(), os.Getegid(), false)
			if row.shared {
				w.append(w.l.Passwd, fmt.Sprintf("www-data:x:%d:%d::/var/www:/usr/sbin/nologin\n", row.uid(w), w.gid))
			}
			w.append(w.l.Passwd, fmtAccount(row.uid(w), w.gid, row.shell))
			_, err := w.keygen()
			if (err == nil) != row.ok || (!row.ok && (!errors.Is(err, ErrUserTaken) || w.presence() != "")) {
				t.Errorf("Keygen = %v, and the layout holds %q; want ok %v, and for a refusal ErrUserTaken and nothing written", err, w.presence(), row.ok)
			}
			if row.ok && slices.Contains(w.calls, "useradd") {
				t.Error("Keygen made an account that was there")
			}
		})
	}
}

func TestKeygenOfAKeyThatFailsMakesNoFileKeyInItsPlace(t *testing.T) {
	for _, row := range []struct {
		name string
		fail func(t *testing.T) error
		want error
	}{
		{"a TPM that fails", func(*testing.T) error { return errBoom }, ErrTPMKeygen},
		{"a TPM key that the chip refuses", func(t *testing.T) error { return exitError(t, ExitKeyLost) }, ErrKeyLost},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newT0World(t)
			w.fail["keys"] = row.fail(t)
			if k, err := w.keygen(); !errors.Is(err, row.want) || k.Held() {
				t.Errorf("Keygen = %v, %v; want %v and no pair", k.Held(), err, row.want)
			}
			if _, err := os.Lstat(w.l.CAKeyFile()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a CA key file is there after the failure: %v", err)
			}
		})
	}
}

func TestStartRunsTheCAWithThePairThatKeygenMade(t *testing.T) {
	for _, tss := range []bool{false, true} {
		w := newWorld(t, t.TempDir(), os.Geteuid(), os.Getegid(), tss)
		if _, err := w.keygen(); err != nil {
			t.Fatal(err)
		}
		w.calls = nil
		if err := w.start(); err != nil {
			t.Fatal(err)
		}
		if want := []string{"init", "systemctl enable", "systemctl restart"}; !slices.Equal(w.calls, want) {
			t.Errorf("ran %v, want %v", w.calls, want)
		}
		if w.seen["init"] != "state staged" || w.seen["systemctl enable"] != "state config" {
			t.Errorf("the layout held %q at --init and %q at the enable", w.seen["init"], w.seen["systemctl enable"])
		}
		w.checkCAAccepts(w.pair.Custody)
		if installed, err := Installed(w.target()); !installed || err != nil {
			t.Errorf("Installed = %v, %v after a start", installed, err)
		}
	}
}

func TestStartRefusesAPairThatIsNotTheOneTheServerReported(t *testing.T) {
	for _, row := range []struct {
		name   string
		break_ func(w *world, s *Spec)
	}{
		{"a CA key that is gone", func(w *world, _ *Spec) { must(t, os.Remove(w.l.CAKeyFile())) }},
		{"a relay key that is gone", func(w *world, _ *Spec) { must(t, os.Remove(w.l.RelayKeyFile())) }},
		{"a spec that names other keys", func(_ *world, s *Spec) { s.CA, s.Relay = s.Relay, s.CA }},
		{"an init that exits with the lost-key code", func(w *world, _ *Spec) { w.fail["init"] = exitError(t, ExitKeyLost) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := newWorld(t, t.TempDir(), os.Geteuid(), os.Getegid(), false)
			if _, err := w.keygen(); err != nil {
				t.Fatal(err)
			}
			s := w.spec()
			row.break_(w, &s)
			if err := Start(t.Context(), s); !errors.Is(err, ErrKeyLost) {
				t.Errorf("Start = %v, want ErrKeyLost", err)
			}
			if installed, _ := Installed(w.target()); installed || strings.Contains(w.presence(), "config") || strings.Contains(w.presence(), "staged") {
				t.Errorf("the refusal left the layout %q", w.presence())
			}
		})
	}
}

func TestAStartWhoseUnitFailsLeavesNoConfigAndARerunStarts(t *testing.T) {
	for _, step := range []string{"systemctl enable", "systemctl restart"} {
		t.Run(step, func(t *testing.T) {
			w := newT0World(t)
			if _, err := w.keygen(); err != nil {
				t.Fatal(err)
			}
			w.fail[step] = errBoom
			if err := w.start(); !errors.Is(err, errBoom) {
				t.Fatalf("Start = %v, want the injected failure", err)
			}
			if installed, _ := Installed(w.target()); installed {
				t.Error("a config is in place after the failure")
			}
			delete(w.fail, step)
			if err := w.start(); err != nil {
				t.Fatalf("the second Start: %v", err)
			}
		})
	}
}

func TestStopKeepsThePairAndAStartAfterItRunsTheSameKeys(t *testing.T) {
	w := newT0World(t)
	w.running()
	before := w.keyBytes()
	w.calls = nil
	if err := Stop(t.Context(), w.target()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.calls, []string{"systemctl disable"}) || w.seen["systemctl disable"] != "state config" {
		t.Errorf("ran %v with the layout %q, want the disable while the config is there", w.calls, w.seen["systemctl disable"])
	}
	if installed, _ := Installed(w.target()); installed || !maps.Equal(w.keyBytes(), before) {
		t.Errorf("after the stop, Installed = %v and the key files changed: %v", installed, !maps.Equal(w.keyBytes(), before))
	}
	if err := w.start(); err != nil {
		t.Errorf("a start after the stop: %v", err)
	}
}

func TestInstalledIsTheConfigAlone(t *testing.T) {
	w := newT0World(t)
	for _, step := range []struct {
		name string
		do   func()
		want bool
	}{
		{"nothing", func() {}, false},
		{"the pair, the account and the state directory", func() { _, _ = w.keygen() }, false},
		{"a start", func() { must(t, w.start()) }, true},
	} {
		step.do()
		if got, err := Installed(w.target()); got != step.want || err != nil {
			t.Errorf("with %s, Installed = %v, %v; want %v", step.name, got, err, step.want)
		}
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
