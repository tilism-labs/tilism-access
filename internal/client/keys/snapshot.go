package keys

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
)

// ErrStateMoved is the save of a read that [Snapshot.Keep] dropped, because another command changed the stored state after the
// read took its snapshot. Nothing is lost: the next read reads again.
var ErrStateMoved = errors.New("another tlmaccess command changed the owner state since this command read it, so what it read was not kept")

// Dropped reports whether err is a save that [Snapshot.Keep] dropped, because the stored state moved ([ErrStateMoved]) or another
// command held the locks for all of the wait ([localstate.ErrBusy]). Neither ends the read: the next read saves what this one
// could not.
func Dropped(err error) bool {
	return errors.Is(err, ErrStateMoved) || errors.Is(err, localstate.ErrBusy)
}

// SayDropped reports whether err is a save that [Snapshot.Keep] dropped ([Dropped]), and writes 1 line on w naming what
// and command only when another command's lock dropped it. A stored state that moved gets none, because the next read
// reads again what this one could not keep.
func SayDropped(w io.Writer, command, what string, err error) bool {
	if errors.Is(err, localstate.ErrBusy) {
		_, _ = fmt.Fprintf(w, "This %s did not keep %s, because another tlmaccess command holds the owner lock. The next tlmaccess %s keeps what it read.\n", command, what, command)
	}
	return Dropped(err)
}

// storedFiles are the stored state that [Snapshot.Keep] holds to what the snapshot read: the files of the owner state
// directory that a read saves into or whose change it reports.
func storedFiles() []string {
	return []string{
		localstate.StateFile, localstate.FollowerFile, localstate.OwedRetiresFile, localstate.OwnerChangesFile, hosts.File,
		localstate.PendingPublishFile, localstate.KeptFile,
	}
}

// Snapshot is the owner state of a command that only reads it and asks the coordination service or, for `tlmaccess login`, the
// person, so that no lock is held while they answer. The command takes it under a short hold ([Admin.TakeSnapshot]), makes its
// calls with no lock, and saves under a second short hold ([Snapshot.Keep]) only when the stored state is still the one that it
// read.
type Snapshot struct {
	Paths localstate.Paths
	State State
	admin Admin
	stamp []byte
}

// TakeSnapshot takes the mode lock and the owner lock, reads the state and the stamp of [storedFiles], runs read, and releases
// the locks. read must ask the network nothing, and a nil read reads only the state. Another command's lock that outlasts
// [Admin.LockWait] is [localstate.ErrBusy].
func (a Admin) TakeSnapshot(ctx context.Context, read func(p localstate.Paths, s State) error) (*Snapshot, error) {
	return a.takeSnapshot(ctx, func(h *HeldState, s State) error {
		if read == nil {
			return nil
		}
		return read(h.Paths, s)
	})
}

// takeSnapshot is [Admin.TakeSnapshot] with read given the held locks, so that [Admin.LockedLogin] can take the lock of the
// login certificate through the owner lock, in the order of every other command.
func (a Admin) takeSnapshot(ctx context.Context, read func(h *HeldState, s State) error) (*Snapshot, error) {
	h, err := a.holdLocks(ctx, a.lockWait())
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Release() }()
	s, err := a.readState()
	if err != nil {
		return nil, err
	}
	stamp, err := stampOf(h.Paths.Owner)
	if err != nil {
		return nil, err
	}
	if err := read(h, s); err != nil {
		return nil, err
	}
	return &Snapshot{Paths: h.Paths, State: s, admin: a, stamp: stamp}, nil
}

// LockedLogin holds the login certificate's lock from the snapshot to the end, so that `ensure` never signs between login's
// signature and its keep, and releases the owner locks while ask waits on the person. A state that moved meanwhile is
// [ErrStateMoved] with nothing written. Retaking the owner locks under the certificate's lock can't deadlock, because every
// holder of the owner lock tries the certificate's lock once and never waits.
func (a Admin) LockedLogin(ctx context.Context, ask func(snap *Snapshot) (keep func() error, err error)) error {
	var cert *localstate.EnsureLock
	snap, err := a.takeSnapshot(ctx, func(h *HeldState, _ State) (err error) {
		cert, err = h.owner.LockEnsure(h.Paths)
		return err
	})
	if err != nil {
		return err
	}
	defer func() { _ = cert.Release() }()
	keep, err := ask(snap)
	if err != nil {
		return err
	}
	if err := snap.Keep(ctx, keep); errors.Is(err, ErrStateMoved) {
		return errLoginMoved
	} else if err != nil {
		return err
	}
	return nil
}

// errLoginMoved is [ErrStateMoved] for `tlmaccess login`, in the words the owner reads at the terminal, because a login is made
// again only by the owner.
var errLoginMoved = stateMoved("another tlmaccess command changed this device's setup while tlmaccess login waited for you, so this login was not kept. Run tlmaccess login again")

type stateMoved string

func (e stateMoved) Error() string { return string(e) }

func (stateMoved) Unwrap() error { return ErrStateMoved }

// Keep takes the locks again and runs keep only when every stored file holds the bytes that the snapshot read; otherwise it is
// [ErrStateMoved], or [localstate.ErrBusy] when another command's lock outlasts [Admin.LockWait], with nothing run. keep asks
// the network nothing, so that the hold stays short, unless an answer means something only while no other command of this
// device can write.
func (snap *Snapshot) Keep(ctx context.Context, keep func() error) error {
	h, err := snap.admin.holdLocks(ctx, snap.admin.lockWait())
	if err != nil {
		return err
	}
	defer func() { _ = h.Release() }()
	stamp, err := stampOf(h.Paths.Owner)
	if err != nil {
		return err
	}
	if !bytes.Equal(stamp, snap.stamp) {
		return ErrStateMoved
	}
	return keep()
}

// stampOf hashes each stored file's name and SHA-256, or a mark for a file that is not there, so that 2 stamps are equal
// only when every file holds the same bytes or is missing in both.
func stampOf(owner string) ([]byte, error) {
	all := sha256.New()
	for _, name := range storedFiles() {
		sum, err := fileSum(filepath.Join(owner, name))
		if err != nil {
			return nil, fmt.Errorf("keys: the stored state can't be read: %w", err)
		}
		_, _ = fmt.Fprintf(all, "%s\x00%x\x00", name, sum)
	}
	return all.Sum(nil), nil
}

// fileSum is the SHA-256 of the file at path, read as a stream, and nil for a file that is not there.
func fileSum(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a fixed name in the owner state directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
