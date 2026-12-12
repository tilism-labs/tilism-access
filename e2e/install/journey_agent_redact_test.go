//go:build unix

package install

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAgentJourneyFailuresDoNotPrintTheJoinToken(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the journey's pseudo-terminal is made on Linux only")
	}
	const seed, deviceSeed = "9f2c41a7e0b35d68c1f4a90e7b2d3c58", "4b7e19c2d05af3862e1c7d94a0b56f31"
	const prints = "printf 'tlmaccess-join-v2 %s\\n' '" + seed + "'\nprintf 'tlmaccess-device-v1 %s\\n' '" + deviceSeed + "'\n"
	tilisms := []struct {
		name string
		run  func(ctx context.Context, j *agentJourney, contains []string) error
	}{
		{"the owner's tlmaccess", func(ctx context.Context, j *agentJourney, contains []string) error {
			_, err := j.run(ctx, 0, contains, nil, "agent", "add", agentName)
			return err
		}},
		{"the agent's tlmaccess", func(ctx context.Context, j *agentJourney, contains []string) error {
			_, err := j.runAgent(ctx, 0, contains, nil, "init", "agent")
			return err
		}},
	}
	for _, c := range []struct {
		name     string
		after    string
		contains []string
		deadline time.Duration
	}{
		{"a run that outlasts its context", "sleep 30\n", nil, time.Second},
		{"an exit that is not the wanted one", "exit 5\n", nil, 20 * time.Second},
		{"an output without the wanted text", "exit 0\n", []string{"is in your policy"}, 20 * time.Second},
	} {
		for _, tl := range tilisms {
			t.Run(tl.name+", "+c.name, func(t *testing.T) {
				dir := t.TempDir()
				bin := filepath.Join(dir, "tlmaccess")
				if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+prints+c.after), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
					t.Fatal(err)
				}
				j := &agentJourney{ownerJourney: &ownerJourney{t: t}}
				if err := j.useTilism(bin, t.TempDir()); err != nil {
					t.Fatal(err)
				}
				if err := j.useAgentTilism(bin, t.TempDir(), filepath.Join(dir, "askpass")); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), c.deadline)
				defer cancel()
				err := tl.run(ctx, j, c.contains)
				switch {
				case err == nil:
					t.Fatal("the run returned nil, want the failure")
				case strings.Contains(err.Error(), seed) || strings.Contains(err.Error(), deviceSeed):
					t.Errorf("the failure %q holds a join token", err)
				case !strings.Contains(err.Error(), "[join token]") || !strings.Contains(err.Error(), "[device token]"):
					t.Errorf("the failure %q shows no marker where a token was, so the row proves nothing", err)
				}
			})
		}
	}
}
