package syncd

import (
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

func TestANewApprovalsJSONWakesSync(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(dir string) *watch
	}{
		{"inotify", func(dir string) *watch {
			return newWatch(dir, testTiming.poll, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}},
		{"poll", func(dir string) *watch { return newPoll(dir, testTiming.poll) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			w := c.make(f.path("outbox"))
			defer w.close()
			f.writeApprovals(1)
			select {
			case <-w.c:
			case <-time.After(5 * time.Second):
				t.Errorf("%s: no wake in 5 s after approvals.json was renamed in", c.name)
			}
		})
	}
}

func TestALostWatchFallsBackToPolling(t *testing.T) {
	f := newFixture(t)
	w := newWatch(f.path("outbox"), testTiming.poll, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer w.close()
	if err := os.Rename(f.path("outbox"), f.path("outbox.old")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.c:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not wake on the outbox moving")
	}
	if err := os.Mkdir(f.path("outbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path("outbox"), 0o300)
	w.rearm()
	chmod(t, f.path("outbox"), spool.OutboxMode)
	if err := os.WriteFile(f.path("outbox", spool.AppliedName), []byte("a report"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.c:
	case <-time.After(5 * time.Second):
		t.Fatal("nothing woke sync in 5 s after the watch was lost")
	}
}
