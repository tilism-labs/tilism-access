package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

var errCrash = errors.New("crash")

func crashAt(point string, nth int) func(string) error {
	seen := 0
	return func(p string) error {
		if p == point {
			if seen++; seen == nth {
				return errCrash
			}
		}
		return nil
	}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // G302: the fixture must be traversable
		t.Fatal(err)
	}
	return reopen(t, d)
}

func reopen(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
		return &Store{}
	}
	return s
}

func content(tag string) Files {
	return Files{
		"10-tilism.conf": {Data: []byte("conf " + tag), Mode: 0o644},
		"revoked.krl":    {Data: []byte("krl " + tag), Mode: 0o644},
		"keys/root":      {Data: []byte("root " + tag), Mode: 0o644},
		"keys/sub/x":     {Data: []byte("x " + tag), Mode: 0o640},
	}
}

func noCheck(string) error { return nil }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, s *Store, name string) {
	t.Helper()
	must(t, s.Install(name, Rendered{}, bundle.Revoked{}.Things(), content(name), noCheck))
}

func putLive(t *testing.T, s *Store, name string) {
	t.Helper()
	put(t, s, name)
	must(t, s.swap(name))
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel+"/"] = fi.Mode().String()
			return nil
		}
		b, err := os.ReadFile(p) //nolint:gosec // G304: a test fixture
		if err != nil {
			return err
		}
		out[rel] = fi.Mode().String() + " " + string(b)
		return nil
	}))
	return out
}

func wholeTree(tag string) map[string]string {
	want := map[string]string{"./": "drwxr-xr-x", "keys/": "drwxr-xr-x", "keys/sub/": "drwxr-xr-x"}
	for p, f := range content(tag) {
		want[p] = f.Mode.String() + " " + string(f.Data)
	}
	return want
}

func assertWhole(t *testing.T, s *Store, name string) {
	t.Helper()
	got := tree(t, filepath.Join(s.dir, genDir, name))
	delete(got, manifestFile)
	delete(got, render.RevokedFile)
	if !reflect.DeepEqual(got, wholeTree(name)) {
		t.Errorf("generation %s is not whole:\n got %v\nwant %v", name, got, wholeTree(name))
	}
}

func generations(t *testing.T, s *Store) []string {
	t.Helper()
	return slices.DeleteFunc(names(t, filepath.Join(s.dir, genDir)), func(n string) bool { return n == publishedFile })
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	must(t, err)
	out := []string{}
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestInstallAndSwapPublishWholeGenerationsWhateverTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	s := newStore(t)
	putLive(t, s, "a")
	putLive(t, s, "b")
	assertWhole(t, s, "a")
	assertWhole(t, s, "b")
	live, lerr := s.Live()
	prev, perr := s.Previous()
	if live != "b" || prev != "a" || lerr != nil || perr != nil {
		t.Fatalf("live %q (%v), previous %q (%v), want b and a", live, lerr, prev, perr)
	}
	if got, err := os.ReadFile(filepath.Join(s.dir, liveLink, "keys", "root")); err != nil || string(got) != "root b" {
		t.Fatalf("reading through the live link: %q, %v", got, err)
	}
}

func TestLiveRevokedReadsTheSetThatInstallWroteAndRefusesAnyOther(t *testing.T) {
	digest := func(seed string) string { sum := sha256.Sum256([]byte(seed)); return hex.EncodeToString(sum[:]) }
	var set []bundle.Thing
	for _, l := range []bundle.ThingLine{{Key: digest("key"), Secret: digest("key")}, {CA: digest("ca"), Secret: digest("ca"), Serial: 1 << 60, Marked: true}} {
		th, err := bundle.ThingOf(l)
		must(t, err)
		set = append(set, th)
	}
	read := func(s *Store) ([]bundle.Thing, error) {
		var got []bundle.Thing
		for th, err := range s.LiveRevoked() {
			if err != nil {
				return got, err
			}
			got = append(got, th)
		}
		return got, nil
	}
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, live string)
		want error
	}{
		{"the set as Install wrote it", nil, nil},
		{"a set that is not the file whose digest the manifest holds", func(t *testing.T, live string) {
			must(t, os.WriteFile(filepath.Join(live, render.RevokedFile), nil, 0o600))
		}, ErrDamaged},
		{"a live link that is gone after a swap", func(t *testing.T, live string) {
			must(t, os.Remove(filepath.Join(filepath.Dir(filepath.Dir(live)), liveLink)))
		}, ErrDamaged},
		{"a manifest that names no set", func(t *testing.T, live string) {
			var m manifest
			raw, err := os.ReadFile(filepath.Join(live, manifestFile)) //nolint:gosec // G304: a test fixture
			must(t, err)
			must(t, json.Unmarshal(raw, &m))
			delete(m.Files, render.RevokedFile)
			raw, err = json.Marshal(m)
			must(t, err)
			must(t, os.WriteFile(filepath.Join(live, manifestFile), raw, 0o644)) //nolint:gosec // G306: the manifest's mode
			must(t, os.Remove(filepath.Join(live, render.RevokedFile)))
		}, ErrDamaged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if got, err := read(s); !errors.Is(err, ErrNoneLive) || len(got) != 0 {
				t.Fatalf("LiveRevoked with no live generation = %v, %v; want ErrNoneLive", got, err)
			}
			must(t, s.Install("a", Rendered{}, slices.Values(set), content("a"), noCheck))
			must(t, s.swap("a"))
			if tc.edit != nil {
				tc.edit(t, filepath.Join(s.dir, genDir, "a"))
			}
			got, err := read(s)
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Errorf("LiveRevoked = %v; want %v", err, tc.want)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, set) {
				t.Errorf("LiveRevoked = %+v, %v; want %+v", got, err, set)
			}
		})
	}
}

func TestACrashAtAnyPointLeavesAConsistentLiveGenerationAndRecoverCleansUp(t *testing.T) {
	for _, tc := range []struct {
		point     string
		nth       int
		wantLive  string
		wantPrev  string
		bComplete bool
	}{
		{point: "file-written", nth: 2, wantLive: "a"},
		{point: "before-rename", nth: 1, wantLive: "a"},
		{point: "after-rename", nth: 1, wantLive: "a", bComplete: true},
		{point: "record-staged", nth: 1, wantLive: "a", bComplete: true},
		{point: "previous-staged", nth: 1, wantLive: "a", bComplete: true},
		{point: "current-staged", nth: 1, wantLive: "a", wantPrev: "a", bComplete: true},
		{point: "after-swap", nth: 1, wantLive: "b", wantPrev: "a", bComplete: true},
	} {
		t.Run(tc.point, func(t *testing.T) {
			s := newStore(t)
			putLive(t, s, "a")
			s.crash = crashAt(tc.point, tc.nth)
			err := s.Install("b", Rendered{}, bundle.Revoked{}.Things(), content("b"), noCheck)
			if err == nil {
				err = s.swap("b")
			}
			if !errors.Is(err, errCrash) {
				t.Fatalf("the run was meant to stop at %s: %v", tc.point, err)
			}

			restarted := reopen(t, s.dir)
			if live, err := restarted.Recover(); err != nil || live != tc.wantLive {
				t.Fatalf("Recover = %q, %v, want %q", live, err, tc.wantLive)
			}
			wantGens, wantRoot := []string{"a"}, []string{"current", "gen"}
			if tc.bComplete {
				wantGens = append(wantGens, "b")
			}
			if tc.wantPrev != "" {
				wantRoot = append(wantRoot, "previous")
			}
			if got := generations(t, s); !reflect.DeepEqual(got, wantGens) {
				t.Errorf("gen/ holds %v, want %v", got, wantGens)
			}
			if got := names(t, s.dir); !reflect.DeepEqual(got, wantRoot) {
				t.Errorf("the state directory holds %v, want %v", got, wantRoot)
			}
			assertWhole(t, restarted, "a")
			if tc.bComplete {
				assertWhole(t, restarted, "b")
			}
			if prev, _ := restarted.Previous(); prev != tc.wantPrev {
				t.Errorf("previous = %q, want %q", prev, tc.wantPrev)
			}

			if !tc.bComplete {
				put(t, restarted, "b")
			}
			must(t, restarted.swap("b"))
			if live, _ := restarted.Live(); live != "b" {
				t.Errorf("the retry left %q live", live)
			}
			assertWhole(t, restarted, "b")
		})
	}
}

func TestInstallRefusesWhatAGenerationMayNotHold(t *testing.T) {
	ok := Files{"f": {Data: []byte("x"), Mode: 0o644}}
	with := func(p string, mode os.FileMode) Files { return Files{p: {Data: []byte("x"), Mode: mode}} }
	for _, tc := range []struct {
		name  string
		gen   string
		files Files
		want  error
	}{
		{"a name with a separator", "a/b", ok, ErrBadName},
		{"a name that starts with a dot", ".a", ok, ErrBadName},
		{"a name that looks like staging", "a.staging", ok, ErrBadName},
		{"a name over 128 bytes", strings.Repeat("a", 129), ok, ErrBadName},
		{"a path that climbs out", "a", with("../x", 0o644), ErrBadFile},
		{"the generation's own directory as a path", "a", with(".", 0o644), ErrBadFile},
		{"the name of the manifest, which Install writes", "a", with(manifestFile, 0o644), ErrBadFile},
		{"the name of the revoked set, which Install writes", "a", with(render.RevokedFile, 0o644), ErrBadFile},
		{"a setuid mode", "a", with("f", 0o644|os.ModeSetuid), ErrBadFile},
		{"a group-writable mode", "a", with("f", 0o664), ErrBadFile},
		{"no file at all", "a", Files{}, ErrBadFile},
		{"no check, which would name a generation that nothing judged", "a", ok, ErrNoCheck},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			check := noCheck
			if errors.Is(tc.want, ErrNoCheck) {
				check = nil
			}
			if err := s.Install(tc.gen, Rendered{}, bundle.Revoked{}.Things(), tc.files, check); !errors.Is(err, tc.want) {
				t.Fatalf("Install = %v, want %v", err, tc.want)
			}
			if got := names(t, s.dir); len(got) != 0 {
				t.Fatalf("a refused Install made %v", got)
			}
		})
	}
}

func TestInstallNamesNothingAndLeavesNoStageWhenItsCheckFailsAndRunsItOnTheStagedFiles(t *testing.T) {
	s := newStore(t)
	putLive(t, s, "a")
	errCheck := errors.New("sshd -t says no")
	var seen string
	err := s.Install("b", Rendered{}, bundle.Revoked{}.Things(), content("b"), func(dir string) error {
		b, rerr := os.ReadFile(filepath.Join(dir, "keys", "sub", "x")) //nolint:gosec // G304: a test fixture
		seen = fmt.Sprintf("%s %s", filepath.Base(dir), b)
		must(t, rerr)
		return errCheck
	})
	if !errors.Is(err, errCheck) {
		t.Fatalf("Install = %v, want the check's error", err)
	}
	if seen != "b.staging x b" {
		t.Errorf("the check saw %q", seen)
	}
	if got := generations(t, s); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("gen/ holds %v", got)
	}
	if err := s.swap("b"); !errors.Is(err, ErrNoGeneration) {
		t.Errorf("Swap of the refused generation = %v", err)
	}
}

func TestInstallNeverOverwritesACompleteGeneration(t *testing.T) {
	s := newStore(t)
	put(t, s, "a")
	if err := s.Install("a", Rendered{}, bundle.Revoked{}.Things(), content("other"), noCheck); !errors.Is(err, ErrExists) {
		t.Fatalf("Install = %v, want ErrExists", err)
	}
	assertWhole(t, s, "a")
}

func TestSwapRefusesAnyNameThatIsNotACompleteGeneration(t *testing.T) {
	s := newStore(t)
	putLive(t, s, "a")
	gens := filepath.Join(s.dir, genDir)
	must(t, os.WriteFile(filepath.Join(gens, "file"), []byte("x"), 0o644)) //nolint:gosec // G306: a test fixture
	must(t, os.Symlink("a", filepath.Join(gens, "link")))
	for _, name := range []string{"missing", "file", "link"} {
		if err := s.swap(name); !errors.Is(err, ErrNoGeneration) {
			t.Errorf("Swap(%q) = %v, want ErrNoGeneration", name, err)
		}
	}
	if live, _ := s.Live(); live != "a" {
		t.Errorf("live = %q after the refusals", live)
	}
}

func TestRecoverReportsALinkThatNamesNoCompleteGenerationAndPrunesOnlyLeftovers(t *testing.T) {
	for name, breakLink := range map[string]func(t *testing.T, s *Store){
		"a target that is gone": func(t *testing.T, s *Store) { relink(t, s, liveLink, "gen/gone") },
		"a target outside gen":  func(t *testing.T, s *Store) { relink(t, s, liveLink, "../elsewhere") },
		"a file in the link's place": func(t *testing.T, s *Store) {
			must(t, os.Remove(filepath.Join(s.dir, liveLink)))
			must(t, os.WriteFile(filepath.Join(s.dir, liveLink), []byte("x"), 0o644)) //nolint:gosec // G306: a test fixture
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			var all []string
			for i := 1; i <= 6; i++ {
				n := fmt.Sprintf("g%d", i)
				putLive(t, s, n)
				all = append(all, n)
			}
			must(t, os.Mkdir(filepath.Join(s.dir, genDir, "z.staging"), 0o750))
			breakLink(t, s)
			if _, err := reopen(t, s.dir).Recover(); !errors.Is(err, ErrBrokenLink) {
				t.Fatalf("Recover = %v, want ErrBrokenLink", err)
			}
			if got := generations(t, s); !reflect.DeepEqual(got, all) {
				t.Errorf("gen/ holds %v, want every complete generation and no leftover: %v", got, all)
			}
		})
	}
}

func relink(t *testing.T, s *Store, link, target string) {
	t.Helper()
	must(t, os.Remove(filepath.Join(s.dir, link)))
	must(t, os.Symlink(target, filepath.Join(s.dir, link)))
}

func TestABrokenPreviousLinkIsRemovedAndStopsNeitherRecoverNorPrune(t *testing.T) {
	for name, call := range map[string]func(*Store) error{
		"Recover": func(s *Store) error { _, err := s.Recover(); return err },
		"Prune":   func(s *Store) error { return s.Prune() },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			base := time.Now().Add(-24 * time.Hour)
			for i := 1; i <= 6; i++ {
				n := fmt.Sprintf("g%d", i)
				put(t, s, n)
				must(t, os.Chtimes(filepath.Join(s.dir, genDir, n), base, base.Add(time.Duration(i)*time.Hour)))
				must(t, s.swap(n))
			}
			relink(t, s, prevLink, "gen/gone")
			if err := call(reopen(t, s.dir)); err != nil {
				t.Fatalf("%s = %v, want success", name, err)
			}
			if live, err := s.Live(); live != "g6" || err != nil {
				t.Fatalf("live = %q, %v, want g6", live, err)
			}
			if got := names(t, s.dir); !reflect.DeepEqual(got, []string{liveLink, genDir}) {
				t.Errorf("the state directory holds %v, want the previous link gone", got)
			}
			if got := generations(t, s); !reflect.DeepEqual(got, []string{"g4", "g5", "g6"}) {
				t.Errorf("gen/ holds %v, want the newest 3", got)
			}
		})
	}
}

func TestSwapRepairsABrokenLiveLinkAndKeepsPrevious(t *testing.T) {
	s := newStore(t)
	putLive(t, s, "a")
	putLive(t, s, "b")
	put(t, s, "c")
	relink(t, s, liveLink, "gen/gone")
	must(t, s.swap("c"))
	live, _ := s.Live()
	prev, _ := s.Previous()
	if live != "c" || prev != "a" {
		t.Fatalf("live %q, previous %q, want c and a", live, prev)
	}
}

func TestPruneKeepsTheLinkedAndTheNewestAndRemovesTheRest(t *testing.T) {
	s := newStore(t)
	base := time.Now().Add(-24 * time.Hour)
	for i := 1; i <= 7; i++ {
		put(t, s, fmt.Sprintf("g%d", i))
		must(t, os.Chtimes(filepath.Join(s.dir, genDir, fmt.Sprintf("g%d", i)), base, base.Add(time.Duration(i)*time.Hour)))
	}
	must(t, s.swap("g1"))
	must(t, s.swap("g2"))
	must(t, os.MkdirAll(filepath.Join(s.dir, genDir, "g8.staging", "keys"), 0o750))
	must(t, os.MkdirAll(filepath.Join(s.dir, genDir, "g9.gc", "keys"), 0o750))
	must(t, s.Prune())
	want := []string{"g1", "g2", "g5", "g6", "g7"}
	if got := generations(t, s); !reflect.DeepEqual(got, want) {
		t.Fatalf("gen/ holds %v, want %v", got, want)
	}
}

func TestEveryCallRefusesATreeSomeoneElseCanReplace(t *testing.T) {
	calls := map[string]func(*Store) error{
		"Install": func(s *Store) error {
			return s.Install("a", Rendered{}, bundle.Revoked{}.Things(), content("a"), noCheck)
		},
		"Swap":     func(s *Store) error { return s.swap("a") },
		"Prune":    func(s *Store) error { return s.Prune() },
		"Recover":  func(s *Store) error { _, err := s.Recover(); return err },
		"Live":     func(s *Store) error { _, err := s.Live(); return err },
		"Previous": func(s *Store) error { _, err := s.Previous(); return err },
	}
	breaks := map[string]func(t *testing.T, s *Store){
		"a group-writable state directory": func(t *testing.T, s *Store) {
			must(t, os.Chmod(s.dir, 0o775)) //nolint:gosec // G302: the group write is the point
		},
		"a gen directory that is a link to a world-writable one": func(t *testing.T, s *Store) {
			open := t.TempDir()
			must(t, os.Chmod(open, 0o777)) //nolint:gosec // G302: the world write is the point
			must(t, os.Symlink(open, filepath.Join(s.dir, genDir)))
		},
	}
	for broken, breakTree := range breaks {
		for name, call := range calls {
			t.Run(broken+"/"+name, func(t *testing.T) {
				s := newStore(t)
				breakTree(t, s)
				before := names(t, s.dir)
				if err := call(s); !errors.Is(err, ErrUnsafe) {
					t.Fatalf("%s = %v, want ErrUnsafe", name, err)
				}
				if got := names(t, s.dir); !reflect.DeepEqual(got, before) {
					t.Fatalf("%s changed %v to %v in an unsafe tree", name, before, got)
				}
			})
		}
	}
}

func TestNewRefusesADirectoryThatIsNotAnAbsoluteCleanPath(t *testing.T) {
	for _, dir := range []string{"state", "", "/var/lib/../lib/tilism"} {
		if _, err := New(dir); !errors.Is(err, ErrBadDir) {
			t.Errorf("New(%q) = %v, want ErrBadDir", dir, err)
		}
	}
}

func TestLiveAndPreviousMakeNothingInAStateDirectoryWithNoGenerations(t *testing.T) {
	s := newStore(t)
	live, lerr := s.Live()
	prev, perr := s.Previous()
	if live != "" || prev != "" || lerr != nil || perr != nil {
		t.Fatalf("Live %q (%v), Previous %q (%v), want empty and no error", live, lerr, prev, perr)
	}
	if got := names(t, s.dir); len(got) != 0 {
		t.Fatalf("a read made %v", got)
	}
}
