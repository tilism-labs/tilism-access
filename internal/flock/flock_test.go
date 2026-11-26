package flock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReleaseReturnsTheUnlockErrorAndTheCloseError(t *testing.T) {
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := Release(f); err != nil {
		t.Fatal(err)
	}
	err = Release(f)
	if !errors.Is(err, unix.EBADF) || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Release of a closed file = %v, want its unlock error (EBADF) and its close error (ErrClosed)", err)
	}
}
