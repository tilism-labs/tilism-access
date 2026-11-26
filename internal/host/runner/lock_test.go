package runner

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/flock/flocktest"
)

func TestTryLockRefusesALockFileThatIsNotARegularFileOnlyRootCanReplace(t *testing.T) {
	for _, row := range []struct {
		name string
		make func(t *testing.T, path string)
	}{
		{"a file that its group can write", func(t *testing.T, path string) { put(t, path, "", 0o660) }},
		{"a FIFO", func(t *testing.T, path string) {
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			path := filepath.Join(dir(t), "lock")
			row.make(t, path)
			done := make(chan error, 1)
			go func() {
				var h Host
				unlock, err := h.TryLock(path)
				if err == nil {
					_ = unlock()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Error("TryLock took a lock on it")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("TryLock waits on it")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("the refused file is gone: %v", err)
			}
		})
	}
}

func TestTryLockUnlockEndsTheLockWhileAnotherDescriptorSharesTheFile(t *testing.T) {
	var h Host
	path := filepath.Join(dir(t), "lock")
	unlock, err := h.TryLock(path)
	if err != nil {
		t.Fatal(err)
	}
	flocktest.ShareLock(t, path)
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	again, err := h.TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after unlock, with a copy of the descriptor still open = %v, want the lock", err)
	}
	_ = again()
}
