package journey

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const helperEnv = "JOURNEY_REQUIRE_HELPER"

const helperProgram = "JOURNEY_REQUIRE_PROGRAM"

const helperInput = "JOURNEY_REQUIRE_INPUT"

// TestRequireHelper is the body that the test below runs in a subprocess, because a skip and a failure end the test that
// calls them.
func TestRequireHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("runs only as the subprocess of TestPrerequisitesSkipUnlessRequired")
	}
	if program := os.Getenv(helperProgram); program != "" {
		RequirePrograms(t, program)
		return
	}
	if name := os.Getenv(helperInput); name != "" {
		if got := Required(t, name); got != "/x/input" {
			t.Errorf("Required(%q) = %q, want the variable's value", name, got)
		}
		return
	}
	CoordinatorBinary(t)
}

// The subprocess has only the variables of its row, so that the COORDINATOR_BIN of the job that runs this test cannot
// reach it.
func TestPrerequisitesSkipUnlessRequired(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const absent = "journey-no-such-program"
	pathEnv := "PATH=" + os.Getenv("PATH")
	for _, c := range []struct {
		name     string
		env      []string
		wantFail bool
		want     string
	}{
		{"no binary and no switch skips", nil, false, "--- SKIP: TestRequireHelper"},
		{"no binary and the switch set fails", []string{EnvRequire + "=1"}, true, "--- FAIL: TestRequireHelper"},
		{"no binary and a switch that is not 1 fails", []string{EnvRequire + "=true"}, true, "--- FAIL: TestRequireHelper"},
		{"a binary passes whatever the switch says", []string{EnvCoordinatorBin + "=/x/coordinator", EnvRequire + "=1"}, false, "--- PASS: TestRequireHelper"},
		{"a program that is not on PATH and no switch skips", []string{helperProgram + "=" + absent, pathEnv}, false, "--- SKIP: TestRequireHelper"},
		{"a program that is not on PATH and the switch set fails and names it", []string{helperProgram + "=" + absent, pathEnv, EnvRequire + "=1"}, true, absent + " on PATH"},
		{"an input that is not set and no switch skips", []string{helperInput + "=JOURNEY_INPUT"}, false, "--- SKIP: TestRequireHelper"},
		{"an input that is not set and the switch set fails and names it", []string{helperInput + "=JOURNEY_INPUT", EnvRequire + "=1"}, true, "JOURNEY_INPUT is not set"},
		{"an input that is set passes and is returned", []string{helperInput + "=JOURNEY_INPUT", "JOURNEY_INPUT=/x/input", EnvRequire + "=1"}, false, "--- PASS: TestRequireHelper"},
		{"a program that is on PATH passes whatever the switch says", []string{helperProgram + "=sh", pathEnv, EnvRequire + "=1"}, false, "--- PASS: TestRequireHelper"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestRequireHelper$", "-test.v")
			cmd.Env = append([]string{helperEnv + "=1", "GORACE=atexit_sleep_ms=0"}, c.env...)
			out, err := cmd.CombinedOutput()
			if failed := err != nil; failed != c.wantFail || !strings.Contains(string(out), c.want) {
				t.Errorf("the helper failed %v, want %v, and printed:\n%s\nwant %q", failed, c.wantFail, out, c.want)
			}
		})
	}
}
