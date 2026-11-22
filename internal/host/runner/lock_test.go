package runner

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
