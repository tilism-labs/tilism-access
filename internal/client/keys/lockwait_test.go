package keys

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

func TestLockedStateWaitsForAnotherCommandsLockForItsBound(t *testing.T) {
	tests := []struct {
		name    string
		bound   time.Duration
		letGoAt time.Duration
		wantRan bool
	}{
		{"a command that lets go within the bound is waited for", time.Second, 200 * time.Millisecond, true},
		{"a command that holds past the bound is busy", 100 * time.Millisecond, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKey(t)
			w.admin.LockWait = tc.bound
			other, err := w.admin.HoldStateWithin(t.Context(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if tc.letGoAt > 0 {
				time.AfterFunc(tc.letGoAt, func() { _ = other.Release() })
			} else {
				t.Cleanup(func() { _ = other.Release() })
			}
			ran := false
			err = w.admin.LockedState(func(localstate.Paths, *State) error {
				ran = true
				return nil
			})
			switch {
			case tc.wantRan && err != nil:
				t.Errorf("LockedState = %v, want a run after the other command let go", err)
			case !tc.wantRan && (!errors.Is(err, localstate.ErrBusy) || err.Error() != localstate.ErrBusy.Error()):
				t.Errorf("LockedState = %v, want %v and nothing more", err, localstate.ErrBusy)
			}
			if ran != tc.wantRan {
				t.Errorf("the command ran = %v, want %v", ran, tc.wantRan)
			}
		})
	}
}

// The waiting command takes both locks together or none, because a wait that kept the mode lock would block every other command
// of its own config base for the whole wait.
func TestWaitForTheOwnerLockDoesNotHoldTheModeLock(t *testing.T) {
	shared := t.TempDir()
	admin := func(config string) Admin {
		return Admin{Getenv: func(k string) string {
			return map[string]string{"XDG_CONFIG_HOME": config, "TILISM_STATE": shared}[k]
		}}
	}
	waiter, other := admin(t.TempDir()), admin(t.TempDir())
	waiterPaths, err := waiter.paths()
	if err != nil {
		t.Fatal(err)
	}
	otherPaths, err := other.paths()
	if err != nil {
		t.Fatal(err)
	}
	mode, err := localstate.LockMode(otherPaths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mode.Release() })
	owner, err := mode.LockOwner(otherPaths)
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan error, 1)
	go func() {
		h, err := waiter.holdLocks(t.Context(), time.Second)
		if err == nil {
			err = h.Release()
		}
		got <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	for {
		if _, err := os.Stat(waiterPaths.ModeLock); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the waiting command made no mode lock")
		case <-time.After(time.Millisecond):
		}
	}
	third, err := localstate.RetryBusy(ctx, time.Millisecond, "the mode lock", func() (*localstate.ModeLock, error) { return localstate.LockMode(waiterPaths) })
	if err != nil {
		t.Fatalf("the mode lock of a command that waits for the owner lock: %v", err)
	}
	_ = third.Release()
	_ = owner.Release()
	if err := <-got; err != nil {
		t.Errorf("the waiting command = %v, want the locks once the other let go", err)
	}
}
