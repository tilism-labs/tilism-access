// Package citier is the guard that every test needing root, a real sshd or a disposable VM calls first: it skips the
// test off the CI runner, and in T2 a skip fails the job. It is test support that no shipped file may import.
package citier

import (
	"os"
	"testing"
)

// marker is the file that the tla-ci runner VM carries and that `make t2` mounts into its container. It holds no
// credential, so it is safe to show to the PR's test code, which runs as root in T2.
const marker = "/etc/tla-ci/marker"

// Require skips the test unless it runs where the tla-ci runner put its marker file. A marker that is not a regular
// file counts as missing, so a directory that Docker made for a missing bind-mount path does not open the gate.
func Require(t testing.TB) {
	t.Helper()
	require(t, marker)
}

func require(t testing.TB, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	switch {
	case err != nil:
		t.Skipf("needs the tla-ci runner, which make t2 provides: %v", err)
	case !fi.Mode().IsRegular():
		t.Skipf("needs the tla-ci runner, which make t2 provides: %s is not a regular file", path)
	}
}
