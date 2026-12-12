// Package citier is the guard that every test needing root, a real sshd or a disposable VM calls first: it skips the test off the CI
// runner, where a skip fails the job. No shipped file may import it.
package citier

import (
	"os"
	"testing"
)

// marker is the file that the tla-ci runner VM carries and that `make integration-root` mounts into its container. It holds the runner's
// kind and no credential, so it is safe to show to the PR's test code, which runs as root.
const marker = "/etc/tla-ci/marker"

// Require skips the test unless it runs where the tla-ci runner put its marker file. A marker that is not a regular file counts as
// missing, so a bind mount that Docker made as a directory for a missing host path does not open the gate.
func Require(t testing.TB) {
	t.Helper()
	require(t, marker)
}

func require(t testing.TB, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	switch {
	case err != nil:
		t.Skipf("needs the tla-ci runner, which make integration-root provides: %v", err)
	case !fi.Mode().IsRegular():
		t.Skipf("needs the tla-ci runner, which make integration-root provides: %s is not a regular file", path)
	}
}
