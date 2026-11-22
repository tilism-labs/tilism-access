package main

import (
	"bytes"
	"strings"
	"testing"
)

const notRoot = 1000

func TestVersionFlagPrintsNameAndVersionAndExitsZero(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(t.Context(), []string{"--version"}, &out, &errOut, notRoot); code != 0 {
		t.Fatalf("--version exited %d, want 0 (stderr %q)", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), name+" ") {
		t.Errorf("output %q does not start with the command name", out.String())
	}
}

func TestBadArgumentsExitTwo(t *testing.T) {
	for _, args := range [][]string{nil, {"apply"}, {"--no-such-flag"}} {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), args, &out, &errOut, notRoot); code != 2 {
			t.Errorf("%q exited %d, want 2", args, code)
		}
	}
}

func TestRunAsRootIsRefusedBeforeTheSpoolIsOpened(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(t.Context(), []string{"-base", "/nonexistent/tilism-access"}, &out, &errOut, 0); code != 2 || !strings.Contains(errOut.String(), "refusing to run as root") {
		t.Errorf("as root it exited %d with %q, want 2 and the refusal", code, errOut.String())
	}
}
