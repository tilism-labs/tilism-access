package lab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Run refuses these before it runs Docker, so the rows need no daemon. Each row names the refusal it expects, because on
// a host with no Docker a Run that did not refuse would fail too, for another reason.
func TestRunRefusesAnOptionThatLeaksTheTestProcessOrReachesTheInternetOrLiftsTheMemoryLimit(t *testing.T) {
	for name, row := range map[string]struct {
		opt  Option
		want string
	}{
		"an Env entry with no equals sign, which Docker copies from the test process": {Env("TOKEN"), "Env entry"},
		"a memory limit of 0, which removes the limit":                                {Memory("0"), "Memory"},
		"a Network that Lab.Network did not make, whose empty name Docker takes as the default bridge": {
			OnNetwork(&Network{}), "Lab.Network",
		},
	} {
		c, err := (&Lab{}).Run(t.Context(), "name", "tag", row.opt)
		switch {
		case err == nil:
			t.Errorf("Run started %s with %s", c.Name, name)
		case !strings.Contains(err.Error(), row.want):
			t.Errorf("Run with %s failed, but not as a refusal naming %q: %v", name, row.want, err)
		}
	}
}

func TestPutRefusesAPathUnderATmpfsMountOfAStartedContainer(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	fake := "#!/bin/sh\necho \"$1\" >>'" + log + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	c, err := (&Lab{}).Start(t.Context(), "name", "tag", OpenRC)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/tmp/key.pub", "tmp/key.pub", "/run/x/y", "/run/lock/l", "/tmp/../tmp/k"} {
		if err := c.Put(t.Context(), File{Path: path, Data: []byte("k"), Mode: 0o644}); err == nil || !strings.Contains(err.Error(), "tmpfs") {
			t.Errorf("Put of %s = %v, want a refusal that names the tmpfs mount", path, err)
		}
	}
	for _, path := range []string{"/root/key.pub", "/tmpfiles/k", "/runner/k", "/var/tmp/k"} {
		if err := c.Put(t.Context(), File{Path: path, Data: []byte("k"), Mode: 0o644}); err != nil {
			t.Errorf("Put of %s = %v, want it to go through", path, err)
		}
	}
	calls, err := os.ReadFile(log) //nolint:gosec // G304: the fake docker's log, in this test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(calls), "cp"); got != 4 {
		t.Errorf("docker cp ran %d times, want 4, once for each path that Put let through: %q", got, calls)
	}
}

// The test's cleanup reports a removal through Remove's error, so a docker that exits 1 must not read as a removed container.
func TestRemoveReportsADockerThatExitedNonzero(t *testing.T) {
	dir := t.TempDir()
	fake := "#!/bin/sh\necho 'Error response from daemon: removal of container x is already in progress' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err := (&Container{Name: "x"}).Remove(t.Context()); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Errorf("Remove = %v, want an error that carries docker's message", err)
	}
}
