package cmdtab

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/scan/scantest"
)

const smallHost = "=== meta hostname\n 77 65 62 31 0a\n=== end\n"

func TestInventoryRefusesANameOrTargetThatIsNotAHostBeforeSSHRuns(t *testing.T) {
	saved := scantest.FakeSSH(t, "printf '%s' '"+smallHost+"'")
	for _, args := range [][]string{{"inventory", "web1=-oProxyCommand=x"}, {"inventory", "a/b"}, {"inventory", "web1=web1;id"}, {"inventory"}} {
		var out, errOut bytes.Buffer
		if code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, args); code != ExitUsage {
			t.Errorf("%q exited %d, want %d: %s", args, code, ExitUsage, errOut.String())
		}
	}
	if saved("argv") != "" {
		t.Error("ssh ran for a name that was refused")
	}
}

func TestInventoryWritesAPrivateFilePerHost(t *testing.T) {
	saved := scantest.FakeSSH(t, "printf '%s' '"+smallHost+"'")
	dir := filepath.Join(t.TempDir(), "facts")
	var out, errOut bytes.Buffer
	if code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, []string{"inventory", "web1=deploy@web1.example.com", "--out", dir}); code != ExitDone {
		t.Fatalf("inventory exited %d: %s", code, errOut.String())
	}
	file := filepath.Join(dir, "web1.json")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v, want 0600", file, info.Mode().Perm())
	}
	if !strings.Contains(out.String(), "web1   read, 0 accounts") || !strings.Contains(saved("argv"), "deploy@web1.example.com") {
		t.Errorf("output %q, ssh argv %q", out.String(), saved("argv"))
	}
}

func TestScanRefusesAHostThatCouldBeAnSSHOptionBeforeSSHRuns(t *testing.T) {
	saved := scantest.FakeSSH(t, "printf '%s' '"+smallHost+"'")
	for _, args := range [][]string{{"scan", "web1;id"}, {"scan", "web1", "a@b@c"}, {"scan"}} {
		var out, errOut bytes.Buffer
		if code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, args); code != ExitUsage {
			t.Errorf("%q exited %d, want %d: %s", args, code, ExitUsage, errOut.String())
		}
	}
	if saved("argv") != "" {
		t.Error("ssh ran for a name that was refused")
	}
}

func TestScanWritesAPrivateReportAndPrintsTheSummary(t *testing.T) {
	saved := scantest.FakeSSH(t, "printf '%s' '"+smallHost+"'")
	report := filepath.Join(t.TempDir(), "report.html")
	var out, errOut bytes.Buffer
	if code := Dispatch(t.Context(), Commands(), Env{Stdout: &out, Stderr: &errOut}, []string{"scan", "web1", "--out", report}); code != ExitDone {
		t.Fatalf("scan exited %d: %s", code, errOut.String())
	}
	info, err := os.Stat(report)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("report: mode %v, want 0600", info.Mode().Perm())
	}
	if !strings.Contains(out.String(), "Found 0 ways in across 1 server") || !strings.Contains(out.String(), "Full report: "+report) {
		t.Errorf("summary = %q", out.String())
	}
	if !strings.Contains(saved("argv"), "ClearAllForwardings=yes") {
		t.Errorf("ssh ran with %q", saved("argv"))
	}
}
