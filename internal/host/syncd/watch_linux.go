package syncd

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

// watchMask is a rename into the outbox, which is how apply puts applied.json in place, and the outbox itself moving
// or going, after which the round's Refresh finds the new one and rearm watches it.
const watchMask = unix.IN_MOVED_TO | unix.IN_MOVE_SELF | unix.IN_DELETE_SELF

// newWatch watches dir with inotify, and polls instead where inotify cannot be had. A rearm that fails closes inotify
// and polls from then on, so that a lost watch never leaves the loop waiting for a wake that cannot come.
func newWatch(dir string, interval time.Duration, log *slog.Logger) *watch {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err == nil {
		if _, err = unix.InotifyAddWatch(fd, dir, watchMask); err != nil {
			_ = unix.Close(fd)
		}
	}
	if err != nil {
		logPoll(log, interval, err)
		return newPoll(dir, interval)
	}
	// A non-blocking descriptor goes to the runtime's poller, so Close ends a Read that waits.
	f := os.NewFile(uintptr(fd), "inotify")
	w := &watch{c: make(chan struct{}, 1), stop: make(chan struct{}), done: func() { _ = f.Close() }}
	w.rearm = func() {
		if _, err := unix.InotifyAddWatch(fd, dir, watchMask); err != nil {
			logPoll(log, interval, err)
			_ = f.Close()
			w.poll(dir, interval)
		}
	}
	go func() {
		buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
		for {
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			if wakes(buf[:n]) {
				w.wake()
			}
		}
	}()
	return w
}

// wakes says whether a read of inotify events holds one that sync wakes for: applied.json renamed in, or an event about
// the outbox itself, IN_IGNORED included.
func wakes(b []byte) bool {
	for len(b) >= unix.SizeofInotifyEvent {
		mask := binary.NativeEndian.Uint32(b[4:8])
		n := int(binary.NativeEndian.Uint32(b[12:16]))
		if len(b) < unix.SizeofInotifyEvent+n {
			return true
		}
		name := b[unix.SizeofInotifyEvent : unix.SizeofInotifyEvent+n]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		if mask&(unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_IGNORED|unix.IN_Q_OVERFLOW) != 0 ||
			(mask&unix.IN_MOVED_TO != 0 && string(name) == spool.AppliedName) {
			return true
		}
		b = b[unix.SizeofInotifyEvent+n:]
	}
	return false
}
