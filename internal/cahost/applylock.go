package cahost

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/daemon"
)

// ErrApplyRuns is an uninstall that found apply's state lock held, and that apply did not run under that lock. Removing the
// keys then could let that run make a pair whose record the uninstall deletes, so the uninstall removes nothing.
var ErrApplyRuns = errors.New("cahost: tlmaccess-apply is running on this machine, so the routine CA is not removed; run the uninstall again in a minute")

// applyLockName is state.Store.Lock's name, which this package can't import, since apply links nothing of the CA's code
// and the CA nothing of apply's.
const applyLockName = "lock"

// ApplyLock is who holds apply's state lock around an uninstall.
type ApplyLock bool

const (
	// TakeApplyLock is an uninstall that takes the lock itself, without a wait, as when root runs it by hand.
	TakeApplyLock ApplyLock = false
	// ApplyHoldsLock is the uninstall that apply runs as its own child while it holds the lock. The lock guards against a
	// race between 2 runs and not against root, so the flag is apply's word that it holds it.
	ApplyHoldsLock ApplyLock = true
)

// takeApplyLock takes apply's state lock around an uninstall, so that no apply run makes the pair again between the removal
// of the keys and the removal of its record. A machine with no apply state directory, or an uninstall under [ApplyHoldsLock],
// takes nothing, and a lock that is held is [ErrApplyRuns].
func takeApplyLock(l Layout, held ApplyLock) (unlock func() error, err error) {
	none := func() error { return nil }
	if held == ApplyHoldsLock {
		return none, nil
	}
	dir := filepath.Dir(l.Record)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return none, nil
	}
	lock, err := daemon.TakeLock(filepath.Join(dir, applyLockName))
	switch {
	case errors.Is(err, daemon.ErrLocked):
		return nil, ErrApplyRuns
	case err != nil:
		return nil, fmt.Errorf("cahost: apply's state lock: %w", err)
	}
	return lock.Close, nil
}
