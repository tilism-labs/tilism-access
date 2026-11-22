//go:build unix

package syncd

import (
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

// watch wakes sync when apply may have put a new outbox/applied.json in place. c holds at most 1 wake, because a round
// reads the report again whatever woke it.
type watch struct {
	c     chan struct{}
	stop  chan struct{}
	rearm func()
	done  func()
}

func (w *watch) wake() {
	select {
	case w.c <- struct{}{}:
	default:
	}
}

func (w *watch) drain() {
	select {
	case <-w.c:
	default:
	}
}

func (w *watch) close() {
	close(w.stop)
	w.done()
}

// newPoll is the watch where the kernel gives none: it wakes on any change of the inode, size or mtime of applied.json.
// Apply replaces the file by rename, so every new report has a new inode.
func newPoll(dir string, interval time.Duration) *watch {
	w := &watch{c: make(chan struct{}, 1), stop: make(chan struct{}), done: func() {}}
	w.poll(dir, interval)
	return w
}

func (w *watch) poll(dir string, interval time.Duration) {
	w.rearm = func() {}
	name := filepath.Join(dir, spool.AppliedName)
	last := statOf(name) // before poll returns, so a report written after it always wakes
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-t.C:
			}
			if now := statOf(name); now != last {
				last = now
				w.wake()
			}
		}
	}()
}

type fileStat struct {
	ino   uint64
	size  int64
	mtime time.Time
}

func statOf(name string) fileStat {
	fi, err := os.Lstat(name)
	if err != nil {
		return fileStat{}
	}
	f := fileStat{size: fi.Size(), mtime: fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		f.ino = st.Ino
	}
	return f
}

func logPoll(log *slog.Logger, interval time.Duration, why error) {
	log.Warn("the outbox is polled, so reports go out within the interval", "interval", interval, "err", logText(why))
}
