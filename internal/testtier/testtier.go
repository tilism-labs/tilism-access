// Package testtier sorts a test into the CI tier that runs it. It is for tests alone: no production package may import
// it, and depguard's testonly rule in .golangci.yml fails a non-test file that does.
package testtier

import "testing"

// Heavy skips t under -short, which check passes, so that the test runs in the nightly stress job and at the release-tag
// gate instead. Call it first in the test.
func Heavy(t testing.TB) {
	t.Helper()
	if testing.Short() {
		t.Skip("heavy: runs in nightly.yml and at the release tag (build-sheets.md, Heavy tests)")
	}
}
