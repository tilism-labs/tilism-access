package scratch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
)

func asRoot(t *testing.T) {
	t.Helper()
	rootownedtest.Trust(t, map[int]bool{0: true, os.Getuid(): true})
}

func stateDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDirIsPrivateInsideTheStateTree(t *testing.T) {
	asRoot(t)
	state := stateDir(t, 0o755)
	d, err := Dir(state, "x-")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(d) != filepath.Join(state, "scratch") {
		t.Fatalf("not under the state tree: %s", d)
	}
	for p, want := range map[string]os.FileMode{d: 0o700, filepath.Dir(d): 0o711} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", p, fi, err, want)
		}
	}
}

// buildScratch is the directory in TLMACCESS_TEST_SCRATCH, owned by the test user under a root-owned directory, so
// rootowned refuses it. Outside the build image the test is skipped without it, and inside the image it fails, so a
// container change cannot drop the test unnoticed.
func buildScratch(t *testing.T) string {
	t.Helper()
	p := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if p == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make")
	}
	return p
}

func TestScratchRefusals(t *testing.T) {
	linkOut := func(t *testing.T) string {
		state, target := stateDir(t, 0o755), stateDir(t, 0o700)
		if err := os.Symlink(target, filepath.Join(state, "scratch")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o700 {
				t.Errorf("the link's target was changed to %v", fi.Mode().Perm())
			}
		})
		return state
	}
	onlyRootTrusted := func(t *testing.T) { rootownedtest.Trust(t, map[int]bool{0: true}) }
	cases := []struct {
		name string
		call func(t *testing.T) (notMade string, err error)
		want string
	}{
		{"Dir in a world-writable state tree", func(t *testing.T) (string, error) {
			state := stateDir(t, 0o777)
			_, err := Dir(state, "x-")
			return filepath.Join(state, "scratch"), err
		}, "world-writable"},
		{"Dir with no state directory", func(t *testing.T) (string, error) {
			_, err := Dir("", "x-")
			return "", err
		}, "no state directory"},
		{"Dir whose scratch directory is a link out of the state tree", func(t *testing.T) (string, error) {
			_, err := Dir(linkOut(t), "x-")
			return "", err
		}, "not a plain directory"},
		{"Fallback with the root directory", func(t *testing.T) (string, error) {
			_, err := Fallback("/", "x-")
			return "", err
		}, "no run directory"},
		{"Fallback with a scratch directory root does not own", func(t *testing.T) (string, error) {
			onlyRootTrusted(t)
			_, err := Fallback(buildScratch(t), "x-")
			return "", err
		}, "not root"},
		{"Usable in a world-writable state tree", func(t *testing.T) (string, error) {
			return "", Usable(stateDir(t, 0o777))
		}, "world-writable"},
		{"Usable when scratch is a link out of the state tree", func(t *testing.T) (string, error) {
			return "", Usable(linkOut(t))
		}, "not a plain directory"},
		{"Usable when scratch cannot be examined", func(t *testing.T) (string, error) {
			state := stateDir(t, 0o000)
			t.Cleanup(func() { _ = os.Chmod(state, 0o755) }) //nolint:gosec // G302: the test's own directory, made removable again
			return "", Usable(state)
		}, "permission denied"},
		{"FallbackUsable with a run directory that is not clean", func(t *testing.T) (string, error) {
			return "", FallbackUsable("/run/tilism/..")
		}, "no run directory"},
		{"FallbackUsable with a scratch directory root does not own", func(t *testing.T) (string, error) {
			onlyRootTrusted(t)
			return "", FallbackUsable(buildScratch(t))
		}, "not root"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asRoot(t)
			notMade, err := c.call(t)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
			if fi, err := os.Lstat(notMade); notMade != "" && err == nil && fi.IsDir() {
				t.Errorf("%s was made in a tree that is not root's alone", notMade)
			}
		})
	}
}

func TestDirSweepsOldLeftovers(t *testing.T) {
	asRoot(t)
	state := stateDir(t, 0o755)
	d, err := Dir(state, "x-")
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(filepath.Dir(d), "probe-old")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, then, then); err != nil {
		t.Fatal(err)
	}
	if _, err := Dir(state, "y-"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("an old leftover survived")
	}
	if _, err := os.Stat(d); err != nil {
		t.Error("a recent directory was swept")
	}
}

func TestTraversableIsReachableAndRemoveDeletesOnlyWhatScratchMade(t *testing.T) {
	asRoot(t)
	store := stateDir(t, 0o755)
	d, err := Traversable(store, "x-")
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{d: 0o711, filepath.Dir(d): 0o711} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want mode %v", p, fi, err, want)
		}
	}
	if filepath.Dir(d) != filepath.Join(store, "probe") {
		t.Errorf("%s is not under the probe root of the store", d)
	}
	other := stateDir(t, 0o755)
	for _, refused := range []string{filepath.Dir(d), filepath.Join(d, "sub"), other, d + "/../.."} {
		if err := Remove(store, refused); err == nil {
			t.Errorf("Remove(%s) succeeded", refused)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a directory outside the scratch root was removed: %v", err)
	}
	if err := Remove(store, d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d); !os.IsNotExist(err) {
		t.Errorf("%s survived Remove: %v", d, err)
	}
}

func TestRemoveRefusesAProbeRootThatRootDoesNotOwn(t *testing.T) {
	asRoot(t)
	store := stateDir(t, 0o755)
	d, err := Traversable(store, "x-")
	if err != nil {
		t.Fatal(err)
	}
	rootownedtest.Trust(t, map[int]bool{0: true})
	if err := Remove(store, d); err == nil || !strings.Contains(err.Error(), "not root") {
		t.Errorf("Remove under a probe root that root does not own = %v; want a refusal that says so", err)
	}
	if _, err := os.Stat(d); err != nil {
		t.Errorf("the directory was removed all the same: %v", err)
	}
}

func TestDirMakesAMissingStateDirectory(t *testing.T) {
	asRoot(t)
	if _, err := Dir(filepath.Join(stateDir(t, 0o755), "state"), "x-"); err != nil {
		t.Fatal(err)
	}
}

func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}
