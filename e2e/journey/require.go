package journey

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const (
	EnvCoordinatorBin = "COORDINATOR_BIN"
	// EnvRequire set to "1" turns a journey's skip into a failure, so a missing coordinator fails the floor suite. Any other
	// non-empty value fails the test, so that a typo such as "true" does not leave the skip in place.
	EnvRequire = "TLA_REQUIRE_COORDINATOR"
)

// Required is the value of the variable name, which a journey needs from its environment. Without it the test skips, or
// fails with EnvRequire set to "1", and it checks only that the variable is set.
func Required(t testing.TB, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		unavailable(t, name+" is not set, and a journey needs it")
	}
	return value
}

// CoordinatorBinary is the path that EnvCoordinatorBin names, as [Required] reads it. Whether it is an executable file is
// for e2e/coord's Start to say.
func CoordinatorBinary(t testing.TB) string {
	t.Helper()
	return Required(t, EnvCoordinatorBin)
}

// RequirePrograms ends the test as [CoordinatorBinary] does, naming every program in names that is not on the PATH of the
// test process, which is the PATH that the journey's children get.
func RequirePrograms(t testing.TB, names ...string) {
	t.Helper()
	var missing []string
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		unavailable(t, "the journey needs "+strings.Join(missing, ", ")+" on PATH, and the test process has no such program")
	}
}

// unavailable is the 1 function of e2e that decides whether a journey may skip: without EnvRequire the test skips, and
// with EnvRequire set to "1" or any other value it fails.
func unavailable(t testing.TB, why string) {
	t.Helper()
	switch require := os.Getenv(EnvRequire); require {
	case "":
		t.Skip(why)
	case "1":
		t.Fatalf("%s, and %s=1 says that a journey must not skip", why, EnvRequire)
	default:
		t.Fatalf("%s, and %s=%q is not 1, the only value that turns the switch on", why, EnvRequire, require)
	}
}
