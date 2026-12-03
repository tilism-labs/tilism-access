package keys

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

// Each stored file has its own row, named here rather than taken from [storedFiles], so that a file left out of the stamp
// fails its row.
func TestKeepSavesOnlyWhatTheStoredStateStillHolds(t *testing.T) {
	const theirs, ours = 1, 2
	writes := func(name string) func(p localstate.Paths, _ *State) error {
		return func(p localstate.Paths, _ *State) error {
			return localstate.WriteFile(filepath.Join(p.Owner, name), []byte("{}"))
		}
	}
	tests := []struct {
		name    string
		between func(p localstate.Paths, s *State) error
		want    error
		checked int64
	}{
		{name: "a state that no command changed takes the read's save", checked: ours},
		{name: "a state that another command saved drops the read's save and stays the other command's", between: func(p localstate.Paths, s *State) error {
			s.Keys[0].Checked = theirs
			return Save(p.Owner, *s)
		}, want: ErrStateMoved, checked: theirs},
		{name: "a follower's record that another command wrote drops the read's save", between: writes(localstate.FollowerFile), want: ErrStateMoved},
		{name: "owed retires that another command wrote drop the read's save", between: writes(localstate.OwedRetiresFile), want: ErrStateMoved},
		{name: "owner changes that another command wrote drop the read's save", between: writes(localstate.OwnerChangesFile), want: ErrStateMoved},
		{name: "a hosts.json that another command wrote drops the read's save", between: writes(hosts.File), want: ErrStateMoved},
		{name: "a change that a publish kept drops the read's save", between: writes(localstate.PendingPublishFile), want: ErrStateMoved},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKey(t)
			snap, err := w.admin.TakeSnapshot(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.between != nil {
				if err := w.admin.LockedState(tc.between); err != nil {
					t.Fatal(err)
				}
			}
			snap.State.Keys[0].Checked = ours
			err = snap.Keep(t.Context(), func() error { return Save(snap.Paths.Owner, snap.State) })
			if !errors.Is(err, tc.want) {
				t.Fatalf("Keep = %v, want %v", err, tc.want)
			}
			stored, err := Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			if got := stored.Keys[0].Checked; got != tc.checked {
				t.Errorf("the stored key was checked at %d, want %d", got, tc.checked)
			}
		})
	}
}

func TestLockedLoginHoldsTheOwnerLocksOnlyToReadAndToKeep(t *testing.T) {
	tests := []struct {
		name   string
		during func(w *world) error
		want   error
	}{
		{"a reader that runs while login waits at its prompt reads, and the login keeps", func(w *world) error {
			_, err := w.admin.TakeSnapshot(t.Context(), nil)
			return err
		}, nil},
		{"a login whose state another command saved while it waited refuses and keeps nothing", func(w *world) error {
			return w.admin.LockedState(func(p localstate.Paths, s *State) error {
				s.Keys[0].Checked++
				return Save(p.Owner, *s)
			})
		}, ErrStateMoved},
		{"a command that wants the certificate lock while login waits at its prompt is refused as busy", func(w *world) error {
			l, err := localstate.TryEnsure(w.paths.Owner)
			if err == nil {
				_ = l.Release()
				return errors.New("the certificate lock was free while login waited")
			}
			if !errors.Is(err, localstate.ErrBusy) {
				return err
			}
			return nil
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKey(t)
			w.admin.LockWait = 10 * time.Millisecond
			kept := false
			err := w.admin.LockedLogin(t.Context(), func(*Snapshot) (func() error, error) {
				if err := tc.during(w); err != nil {
					t.Fatalf("the other command, while login waits: %v", err)
				}
				return func() error { kept = true; return nil }, nil
			})
			if !errors.Is(err, tc.want) || kept != (tc.want == nil) {
				t.Fatalf("LockedLogin = %v and kept: %v, want %v and kept: %v", err, kept, tc.want, tc.want == nil)
			}
			if err != nil && !strings.Contains(err.Error(), "Run tilism login again") {
				t.Errorf("LockedLogin = %q, want it to say to run tilism login again", err)
			}
		})
	}
}
