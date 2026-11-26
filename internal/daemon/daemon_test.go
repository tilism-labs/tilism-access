package daemon

import (
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/flock/flocktest"
)

func TestCloseEndsTheLockWhileAnotherDescriptorSharesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	held, err := TakeLock(path)
	if err != nil {
		t.Fatal(err)
	}
	flocktest.ShareLock(t, path)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := TakeLock(path)
	if err != nil {
		t.Fatalf("TakeLock after Close, with a copy of the descriptor still open = %v, want the lock", err)
	}
	_ = again.Close()
}
