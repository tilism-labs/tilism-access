package sshsigtest

import (
	"os"
	"testing"
)

// ScratchDir is a new 0700 directory, removed when the test ends, that the real verifier accepts for its working files, from
// TLMACCESS_TEST_SCRATCH. Outside the build container the test is skipped, and t.TempDir is no substitute because the
// verifier refuses /tmp.
func ScratchDir(t testing.TB) string {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TLMACCESS_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	dir, err := os.MkdirTemp(parent, "test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // dir is the directory MkdirTemp just made
	return dir
}
