//go:build unix

package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/e2e/journey"
	"github.com/tilism-labs/tilism-access/e2e/lab"
)

func TestAFailedStepOnASystemdServerReportsTheStatusOfItsUnits(t *testing.T) {
	const seed = "5d1e0c97ab34f2680e9d7c13a45b6f28"
	dir := t.TempDir()
	for name, script := range map[string]string{
		"docker":     "shift 3\nexec \"$@\"\n",
		"systemctl":  "echo \"systemctl $*\"\ncase \"$*\" in *tlmaccess-syncd*) echo 'tlmaccess-syncd.service - sync  Active: failed (Result: exit-code)';; esac\n",
		"journalctl": "echo \"journalctl $*\"\necho 'tlmaccess-syncd[41]: status=226/NAMESPACE'\nprintf 'tlmaccess-join-v1 %s\\n' '" + seed + "'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // G306: a fake must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	j := &ownerJourney{t: t}
	ca := &sysvHost{t: t, c: &lab.Container{Name: "ca1"}, state: systemdState}
	j.systemd = []*sysvHost{ca}
	err := journey.Journey{
		Name:   "agent",
		Steps:  []journey.Step{{Name: "host add pins ca1", Run: func(context.Context) error { return errors.New("tlmaccess-syncd did not stay up") }}},
		OnFail: j.failureState,
	}.Run(t.Context())
	if err == nil {
		t.Fatal("the journey passed, want the failure of its step")
	}
	for _, want := range []string{"tlmaccess-syncd did not stay up", "the state of ca1:", "Active: failed (Result: exit-code)", "status=226/NAMESPACE", "systemctl --failed", "systemctl status"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the failure lacks %q:\n%s", want, err)
		}
	}
	if strings.Contains(err.Error(), seed) {
		t.Errorf("the failure holds the join token:\n%s", err)
	}
}
