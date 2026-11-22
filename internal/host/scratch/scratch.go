// Package scratch is where root-run host code keeps its short-lived files, inside tilism's own state tree and never the
// shared temporary directory. What lives here is later believed, so the whole path must pass rootowned before anything
// is written into it.
package scratch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

const probeRoot = "probe"

// Dir makes a fresh 0700 directory under <stateDir>/scratch and returns it; the caller removes it. Every component up
// to the 0711 scratch directory must be replaceable by root alone, else Dir refuses.
func Dir(stateDir, pattern string) (string, error) {
	if stateDir == "" {
		return "", fmt.Errorf("scratch: no state directory")
	}
	return makeIn(stateDir, "scratch", 0o711, pattern)
}

// Traversable makes a fresh 0711 directory under <storeDir>/probe for a reader that drops privilege, such as the probe
// sshd's account, which cannot enter the 0700 state directory. The same checks as for Dir apply to its whole chain.
func Traversable(storeDir, pattern string) (string, error) {
	dir, err := makeIn(storeDir, probeRoot, 0o711, pattern)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o711); err != nil { //nolint:gosec // G302: see above
		return "", errors.Join(fmt.Errorf("scratch: %w", err), Remove(storeDir, dir))
	}
	return dir, nil
}

// Remove deletes dir, a directory that Traversable made for storeDir, and what it holds. It refuses any other path, and
// refuses when the chain to the probe root is no longer root's alone.
func Remove(storeDir, dir string) error { return remove(storeDir, probeRoot, dir) }

func RemoveDir(stateDir, dir string) error { return remove(stateDir, "scratch", dir) }

func remove(parent, name, dir string) error {
	if rootowned.Unclean(dir) != "" || rootowned.Unclean(parent) != "" || filepath.Dir(dir) != filepath.Join(parent, name) {
		return fmt.Errorf("scratch: %q is not a directory made under %q", dir, parent)
	}
	if why := rootowned.Problem(filepath.Dir(dir)); why != "" {
		return fmt.Errorf("scratch: %s", why)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("scratch: %w", err)
	}
	return nil
}

// Fallback is Dir under the platform's run directory (/run/tilism on Linux), root 0700, for checks that need no
// unprivileged reader when the state tree cannot be trusted. It is created on first use and checked like the state
// tree.
func Fallback(runDir, pattern string) (string, error) {
	if badRunDir(runDir) {
		return "", fmt.Errorf("scratch: no run directory")
	}
	return makeIn(filepath.Dir(runDir), filepath.Base(runDir), 0o700, pattern)
}

// badRunDir is whether runDir cannot name a directory to make under its parent. Fallback chmods and sweeps it, so an
// unclean path (as "/run/tilism/..") or "/" must not get that far.
func badRunDir(runDir string) bool {
	return rootowned.Unclean(runDir) != "" || runDir == "/"
}

// Usable is whether Dir would make a directory, judged without creating anything: nil, or why not.
func Usable(stateDir string) error { return usableIn(stateDir, "scratch") }

func FallbackUsable(runDir string) error {
	if badRunDir(runDir) {
		return fmt.Errorf("scratch: no run directory")
	}
	return usableIn(filepath.Dir(runDir), filepath.Base(runDir))
}

func usableIn(parent, name string) error {
	if parent == "" {
		return fmt.Errorf("scratch: no state directory")
	}
	if why := rootowned.Problem(parent); why != "" {
		return fmt.Errorf("scratch: %s", why)
	}
	root := filepath.Join(parent, name)
	fi, err := os.Lstat(root)
	switch {
	case os.IsNotExist(err):
		return nil
	case err != nil:
		return fmt.Errorf("scratch: %w", err)
	case !fi.IsDir():
		return fmt.Errorf("scratch: %s is not a plain directory", root)
	}
	if why := rootowned.Problem(root); why != "" {
		return fmt.Errorf("scratch: %s", why)
	}
	return nil
}

// makeIn makes <parent>/<name> (perm) after checking parent's whole chain, then a fresh 0700 directory inside it.
func makeIn(parent, name string, perm os.FileMode, pattern string) (string, error) {
	// Nothing is created or changed until the tree is known to be root's alone: a writable one could hold a planted
	// link for root to follow.
	if why := rootowned.Problem(parent); why != "" {
		return "", fmt.Errorf("scratch: %s", why)
	}
	// A host not yet enrolled has no state directory yet. It is root's and 0755, so the unprivileged sync user can
	// reach its own subdirectory.
	if err := os.MkdirAll(parent, 0o755); err != nil { //nolint:gosec // G301: see above
		return "", fmt.Errorf("scratch: %w", err)
	}
	root := filepath.Join(parent, name)
	fi, err := os.Lstat(root)
	switch {
	case os.IsNotExist(err):
		if err := os.Mkdir(root, perm); err != nil {
			return "", fmt.Errorf("scratch: %w", err)
		}
	case err != nil:
		return "", fmt.Errorf("scratch: %w", err)
	case !fi.IsDir(): // a link or a file: never followed
		return "", fmt.Errorf("scratch: %s is not a plain directory", root)
	}
	if err := os.Chmod(root, perm); err != nil { // a umask or an older mode must not decide who can list it
		return "", fmt.Errorf("scratch: %w", err)
	}
	if why := rootowned.Problem(root); why != "" {
		return "", fmt.Errorf("scratch: %s", why)
	}
	sweep(root)
	return os.MkdirTemp(root, pattern)
}

// sweep removes what a crashed run left behind (an old probe directory holds an ephemeral private key): anything in
// scratch older than a day.
func sweep(root string) {
	es, _ := os.ReadDir(root)
	for _, e := range es {
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			_ = os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
}
