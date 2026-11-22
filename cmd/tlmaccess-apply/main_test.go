package main

import (
	"fmt"
	"testing"

	"github.com/tilism-labs/tilism-access/packaging"
)

// A binary with a different key, or none, would check a release against a key that the build did not pin.
func TestTheBinaryTrustsThePackagedReleaseKey(t *testing.T) {
	got := env().ReleaseKey
	if got == "" || got != packaging.ReleasePub() {
		t.Errorf("env().ReleaseKey is %d bytes, and packaging.ReleasePub() is %d; want them equal and not empty", len(got), len(packaging.ReleasePub()))
	}
}

func TestTheMemoryLimitIsTheApplyUnits(t *testing.T) {
	units, err := packaging.ReadUnit("tlmaccess-apply.service")
	if err != nil {
		t.Fatal(err)
	}
	environment, _ := packaging.Value(units, "Service", "Environment")
	if want := fmt.Sprintf("GOMEMLIMIT=%dMiB", memoryLimit>>20); environment != want {
		t.Errorf("the apply unit has Environment=%q; want %q, which is main's memoryLimit", environment, want)
	}
}
