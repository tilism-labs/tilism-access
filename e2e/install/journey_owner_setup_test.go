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

func TestHolderSocketsFitOnlyAShortHome(t *testing.T) {
	const short = "/tmp/jh-1234567890"
	long := "/" + strings.Repeat("deep/", 20) + "jh-1234567890"
	if err := holderSocketsFit(short); err != nil {
		t.Errorf("holderSocketsFit(%q) = %v, want nil for a home of %d bytes", short, err, len(short))
	}
	err := holderSocketsFit(long)
	if err == nil || !strings.Contains(err.Error(), long) || !strings.Contains(err.Error(), "at most") {
		t.Errorf("holderSocketsFit(%q) = %v, want an error that names the home and the limit", long, err)
	}
}

func TestOwnerJourneyStopsAPassphraseThatIsAskedAgainAndAgain(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the journey's pseudo-terminal is made on Linux only")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "tlmaccess")
	script := "#!/bin/sh\nwhile :; do printf '" + promptOwnerKey + "'; read p; done\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil { //nolint:gosec // G306: the script must be executable
		t.Fatal(err)
	}
	j := &ownerJourney{t: t}
	if err := j.useTilism(bin, dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err := j.run(ctx, 0, nil, nil, "publish")
	if err == nil || !strings.Contains(err.Error(), "more than") || strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Errorf("run = %v, want the error of a passphrase that came more than %d times, before the deadline", err, maxPassphraseAsks)
	}
}
