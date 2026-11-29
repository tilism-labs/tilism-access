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

// watch wakes sync when apply may have put a new outbox file of [watched] in place. c holds at most 1 wake, because a
// round reads them again whatever woke it.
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

// watched are the outbox files that wake sync when apply puts a new one in place: the applied report, which starts a round
// of Fetch, and approvals.json, whose certificates an agent is waiting for.
var watched = [...]string{spool.AppliedName, spool.ApprovalsName}

// newPoll is the watch where the kernel gives none: it wakes on any change of the inode, size or mtime of a watched file.
// Apply replaces each by rename, so every new file has a new inode.
func newPoll(dir string, interval time.Duration) *watch {
	w := &watch{c: make(chan struct{}, 1), stop: make(chan struct{}), done: func() {}}
	w.poll(dir, interval)
	return w
}

func (w *watch) poll(dir string, interval time.Duration) {
	w.rearm = func() {}
	statAll := func() (all [len(watched)]fileStat) {
		for i, name := range watched {
			all[i] = statOf(filepath.Join(dir, name))
		}
		return all
	}
	last := statAll() // before poll returns, so a file written after it always wakes
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-t.C:
			}
			if now := statAll(); now != last {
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
