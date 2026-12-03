package keys

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// EndHold is the locks that `tilism state end-account` holds for its whole run: the mode lock, and the owner lock and the lock
// of the login certificate of the owner state directory, until [EndHold.EndOwner] moves those 2 with the directory.
type EndHold struct {
	Paths  localstate.Paths
	mode   *localstate.ModeLock
	owner  *localstate.OwnerLock
	ensure *localstate.EnsureLock
}

// HoldToEnd takes the mode lock, the owner lock and the lock of the login certificate, in the order of every other command, each
// without a wait, so that a held one is [localstate.ErrBusy] before anything is read. The caller releases them with
// [EndHold.Release].
func (a Admin) HoldToEnd() (*EndHold, error) {
	h, err := a.holdLocks(context.Background(), 0)
	if err != nil {
		return nil, err
	}
	ensure, err := h.owner.LockEnsure(h.Paths)
	if err != nil {
		return nil, errors.Join(err, h.Release())
	}
	return &EndHold{Paths: h.Paths, mode: h.mode, owner: h.owner, ensure: ensure}, nil
}

// EndOwner renames the owner state directory to its ended directory and returns that directory and its locks, which
// [EndHold.Release] then no longer releases. ended is "" when the rename did not happen.
func (h *EndHold) EndOwner(now time.Time) (ended string, held *localstate.RetiredLock, err error) {
	ended, held, err = h.mode.EndOwner(h.Paths, h.owner, h.ensure, now)
	if held != nil {
		h.owner, h.ensure = nil, nil
	}
	return ended, held, err
}

func (h *EndHold) LockRetired(dir string) (*localstate.RetiredLock, error) {
	return h.mode.LockRetired(dir)
}

// RemoveOwnerMode drops the owner mode from the mode file, so that the next owner setup starts as on a machine that never
// had one. A mode file with no owner mode is left as it is.
func (h *EndHold) RemoveOwnerMode() error {
	stored, err := machine.Read(h.Paths.Mode)
	if err != nil {
		return err
	}
	if _, ok := stored[machine.Owner]; !ok {
		return nil
	}
	delete(stored, machine.Owner)
	return machine.Write(h.Paths.Mode, stored)
}

// Release ends the locks that h still holds, the certificate's first and the mode lock last, and returns their errors.
func (h *EndHold) Release() error {
	var errs []error
	if h.ensure != nil {
		errs = append(errs, h.ensure.Release())
	}
	if h.owner != nil {
		errs = append(errs, h.owner.Release())
	}
	return errors.Join(append(errs, h.mode.Release())...)
}

// EndedState is the state in root, the ended directory dir, with holds true, or the zero State and holds false when dir holds
// none, as after a deletion that a crash cut short.
func EndedState(root *os.Root, dir string) (s State, holds bool, err error) {
	s, err = loadIn(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return State{}, false, nil
	case err != nil:
		return State{}, false, fmt.Errorf("keys: the state in %s can't be read, so nothing says which keys to end, and Tilism Access keeps it: %w", dir, err)
	}
	return s, true, nil
}

// RetireEnded ends what s kept of its device's keys outside dir, and then waits until no holder answers at a socket in dir's
// own run directory, so that each holder has ended before the run deletes dir. Every failure is returned, joined, after the
// rest was tried, and the caller then keeps dir, so a rerun tries again.
func (a Admin) RetireEnded(ctx context.Context, root *os.Root, dir string, s State) error {
	d := stateDir{path: dir, root: root}
	return errors.Join(a.retire(ctx, d, s, nil), a.awaitHolders(ctx, d, s))
}

func (a Admin) awaitHolders(ctx context.Context, d stateDir, s State) error {
	login, err := readagent.LoginSocketPath(d.path)
	if err != nil {
		return err
	}
	socks := []string{login}
	if s.ReadKey != "" {
		read, err := names.KeyLine(s.ReadKey)
		if err != nil {
			return fmt.Errorf("keys: the read key of the ended state: %w", err)
		}
		switch sock, err := readagent.SocketPath(a.Getenv, d.path, read); {
		case err != nil:
			return err
		case d.deletesSocket(sock):
			socks = append(socks, sock)
		}
	}
	var errs []error
	for _, sock := range socks {
		errs = append(errs, readagent.AwaitEnd(ctx, sock))
	}
	return errors.Join(errs...)
}
