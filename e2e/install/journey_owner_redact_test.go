//go:build unix

package install

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/e2e/journey"
)

func TestOwnerJourneyFailuresDoNotPrintTheRecoveryPassphrase(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the journey's pseudo-terminal is made on Linux only")
	}
	const words = "abacus yo-yo zebra"
	const notice = "printf 'The file is encrypted with this passphrase, shown once:\\n\\n  %s\\n\\nSave it.\\n' '" + words + "'\n"
	const ask = "printf 'Press Enter once you have saved it: '; read saved\n"
	for _, c := range []struct {
		name     string
		after    string
		deadline time.Duration
		step     func(ctx context.Context, j *ownerJourney) error
	}{
		{"a run that outlasts its context", ask + "printf 'working'; sleep 30\n", time.Second, func(ctx context.Context, j *ownerJourney) error {
			_, err := j.run(ctx, 0, nil, []journey.Rule{j.saved()}, "init", "owner")
			return err
		}},
		{"an exit that is not the wanted one", ask + "exit 5\n", 20 * time.Second, func(ctx context.Context, j *ownerJourney) error {
			_, err := j.run(ctx, 0, nil, []journey.Rule{j.saved()}, "init", "owner")
			return err
		}},
		{"an output without the wanted text", ask + "exit 0\n", 20 * time.Second, func(ctx context.Context, j *ownerJourney) error {
			_, err := j.run(ctx, 0, []string{"tenant create"}, []journey.Rule{j.saved()}, "init", "owner")
			return err
		}},
		{"an init owner whose anchor heading has drifted", ask + "printf 'Ask the operator to run tenant create with\\n'; exit 3\n", 20 * time.Second,
			func(ctx context.Context, j *ownerJourney) error { return j.initOwner(ctx) }},
		{"an exit between the notice and the question that ends it", "exit 5\n", 20 * time.Second, func(ctx context.Context, j *ownerJourney) error {
			_, err := j.run(ctx, 0, nil, []journey.Rule{j.saved()}, "init", "owner")
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "tilism")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+notice+c.after), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
				t.Fatal(err)
			}
			j := &ownerJourney{t: t}
			if err := j.useTilism(bin, dir); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), c.deadline)
			defer cancel()
			err := c.step(ctx, j)
			switch {
			case err == nil:
				t.Fatal("the step returned nil, want the failure")
			case strings.Contains(err.Error(), words):
				t.Errorf("the failure %q holds the recovery passphrase", err)
			case !strings.Contains(err.Error(), "[recovery passphrase]"):
				t.Errorf("the failure %q shows no notice where the passphrase was, so the row proves nothing", err)
			}
		})
	}
}

func TestRedactIsSafeWhileAStepStillRedacts(t *testing.T) {
	const words = "abacus yo-yo zebra"
	notice := "The file is encrypted with this passphrase, shown once:\n\n  " + words + "\n\nSave it.\n"
	j := &ownerJourney{t: t}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 200 {
				if got := j.redact(notice); strings.Contains(got, words) {
					t.Errorf("redact left the passphrase in %q", got)
					return
				}
			}
		})
	}
	wg.Wait()
}
