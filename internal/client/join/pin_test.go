package join

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

const pinID = "0123456789abcdef0123456789abcdef"

var (
	pinJoin  = []byte("the join that the approver verified")
	pinOther = []byte("another join of the invite")
	pinEnd   = frozen.Add(time.Hour)
)

func openPins(t *testing.T, owner string, now time.Time) *Pins {
	t.Helper()
	p, err := OpenPins(owner, now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func pinned(t *testing.T, owner, id string, end time.Time) *Pins {
	t.Helper()
	p := openPins(t, owner, frozen)
	if err := p.Pin(id, pinJoin, end); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestThePinStoreKeepsOneJoinPerInviteAndRefusesWhatItCannotTrust(t *testing.T) {
	for _, tc := range []struct {
		name    string
		run     func(t *testing.T, owner string) error
		wantErr bool
		is      error
	}{
		{name: "the same join of the invite again is the pin that it holds", run: func(t *testing.T, owner string) error {
			return pinned(t, owner, pinID, pinEnd).Pin(pinID, pinJoin, pinEnd)
		}},
		{name: "another join of the invite is Pinned", wantErr: true, is: ErrPinned, run: func(t *testing.T, owner string) error {
			return pinned(t, owner, pinID, pinEnd).Pin(pinID, pinOther, pinEnd)
		}},
		{name: "an invite_id outside its grammar never becomes a path", wantErr: true, run: func(t *testing.T, owner string) error {
			err := openPins(t, owner, frozen).Pin("../"+pinID, pinJoin, pinEnd)
			if _, serr := os.Lstat(filepath.Join(owner, pinID)); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("a file was made outside the store: %v", serr)
			}
			return err
		}},
		{name: "a link planted at a pin path is refused", wantErr: true, run: func(t *testing.T, owner string) error {
			target := filepath.Join(t.TempDir(), "pin")
			if err := os.WriteFile(target, pinLine(sha256.Sum256(pinJoin), pinEnd), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(owner, localstate.InvitePinsDir)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, pinID)); err != nil {
				t.Fatal(err)
			}
			_, err := OpenPins(owner, frozen)
			return err
		}},
		{name: "a pin directory that is a link is refused", wantErr: true, run: func(t *testing.T, owner string) error {
			if err := os.Symlink(t.TempDir(), filepath.Join(owner, localstate.InvitePinsDir)); err != nil {
				t.Fatal(err)
			}
			_, err := OpenPins(owner, frozen)
			return err
		}},
		{name: "a clock that steps past the end and back keeps the pin and its count", wantErr: true, is: ErrPinned, run: func(t *testing.T, owner string) error {
			p := pinned(t, owner, pinID, pinEnd)
			if _, err := p.Miss(pinID); err != nil {
				t.Fatal(err)
			}
			tmp := filepath.Join(owner, localstate.InvitePinsDir, localstate.TempName(missName(pinID, 2)))
			if err := os.WriteFile(tmp, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			openPins(t, owner, pinEnd.Add(pinSkew+time.Second))
			if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the ended invite's temporary file is still there: %v", err)
			}
			back := openPins(t, owner, frozen)
			if n, err := back.Misses(pinID); n != 1 || err != nil {
				t.Errorf("the count after the clock stepped back = %d, %v; want 1", n, err)
			}
			return back.Pin(pinID, pinOther, pinEnd)
		}},
		{name: "a kept request goes at the request's ts plus 86,430 seconds and its pin stays", run: func(t *testing.T, owner string) error {
			open := func(now time.Time) *Pins {
				p, err := OpenRequestPins(owner, now)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			end := frozen.Add(requestRun)
			p := open(frozen)
			if err := p.Pin(pinID, pinJoin, end); err != nil {
				t.Fatal(err)
			}
			if err := p.keep(pinID, []byte("the request")); err != nil {
				t.Fatal(err)
			}
			kept := filepath.Join(owner, localstate.JoinRequestPinsDir, keptName(pinID))
			open(frozen.Add(ConfirmLife))
			if _, err := os.Lstat(kept); err != nil {
				t.Errorf("the kept request at ts plus 86,430 seconds: %v, want it kept", err)
			}
			open(frozen.Add(ConfirmLife + time.Second))
			if _, err := os.Lstat(kept); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the kept request a second after: %v, want it swept", err)
			}
			return open(frozen).Pin(pinID, pinJoin, end)
		}},
		{name: "a code that differs counts only with its invite's pin", wantErr: true, run: func(t *testing.T, owner string) error {
			_, err := openPins(t, owner, frozen).Miss(pinID)
			return err
		}},
		{name: "a 4th code that differs makes no 4th count file", run: func(t *testing.T, owner string) error {
			p := pinned(t, owner, pinID, pinEnd)
			for i, want := range []int{1, 2, MaxMisses, MaxMisses} {
				if n, err := p.Miss(pinID); n != want || err != nil {
					t.Errorf("Miss %d = %d, %v; want %d", i+1, n, err, want)
				}
			}
			names, err := os.ReadDir(filepath.Join(owner, localstate.InvitePinsDir))
			if len(names) != 1+MaxMisses {
				t.Errorf("the store holds %d files, want the pin and %d counts", len(names), MaxMisses)
			}
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			switch err := tc.run(t, t.TempDir()); {
			case tc.wantErr && err == nil:
				t.Error("got no error, want a refusal")
			case !tc.wantErr && err != nil:
				t.Errorf("got %v, want no error", err)
			case tc.is != nil && !errors.Is(err, tc.is):
				t.Errorf("got %v, want %v", err, tc.is)
			}
		})
	}
}

func TestARestartedApproverKeepsItsPinAndCount(t *testing.T) {
	owner := t.TempDir()
	first := pinned(t, owner, pinID, pinEnd)
	for range 2 {
		if _, err := first.Miss(pinID); err != nil {
			t.Fatal(err)
		}
	}
	again := openPins(t, owner, frozen)
	if err := again.Pin(pinID, pinOther, pinEnd); !errors.Is(err, ErrPinned) {
		t.Errorf("Pin of another join after a restart = %v, want %v", err, ErrPinned)
	}
	if n, err := again.Misses(pinID); n != 2 || err != nil {
		t.Errorf("Misses after a restart = %d, %v; want 2", n, err)
	}
	if n, err := again.Miss(pinID); n != MaxMisses || err != nil {
		t.Errorf("the 3rd Miss after a restart = %d, %v; want %d", n, err, MaxMisses)
	}
}

func TestTwoApproversOnOneDeviceShareTheCount(t *testing.T) {
	owner := t.TempDir()
	approvers := [2]*Pins{openPins(t, owner, frozen), openPins(t, owner, frozen)}
	for i := range 16 {
		id := fmt.Sprintf("%032x", i)
		if err := approvers[0].Pin(id, pinJoin, pinEnd); err != nil {
			t.Fatal(err)
		}
		var got [2]int
		var wg sync.WaitGroup
		start := make(chan struct{})
		for j, p := range approvers {
			wg.Go(func() {
				<-start
				n, err := p.Miss(id)
				if err != nil {
					t.Error(err)
				}
				got[j] = n
			})
		}
		close(start)
		wg.Wait()
		if n, err := approvers[1].Misses(id); n != 2 || err != nil || got[0]+got[1] != 3 {
			t.Errorf("invite %d: the 2 misses took tries %v and the count is %d, %v; want tries 1 and 2 and a count of 2", i, got, n, err)
		}
	}
}
