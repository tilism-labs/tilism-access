//go:build unix

package spool

import (
	"errors"
	"fmt"
	"path"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// These are the names in sync/ of sync's posted cursors, 1 per queue of numbered reports. Sync writes them, and apply
// removes them only in [Spool.ForgetPosted].
const (
	PostedLoginsName  = "posted-logins"
	PostedClaimsName  = "posted-claims"
	PostedRecordsName = "posted-records"
)

// LastApplied reads outbox/applied.json, the newest applied report that apply sealed. A host that has written none gives
// an error that Is os.ErrNotExist.
func (s *Spool) LastApplied() (wire.Sealed, error) {
	return readSealed(s.outbox, AppliedName, s.l.RootUID)
}

// ForgetPosted removes the outbox's reports, policy.json, approvals.json and sync's posted cursors for a host whose
// reports go to another tenant from now on, and returns how many login, claim and record files it removed. The caller
// holds the state lock and changes etc/sync.json only after this returns, so sync never posts what is left under the new
// tenant. Each directory is synced after its removals, so a crash never brings a removed report back.
func (s *Spool) ForgetPosted() (int, error) {
	errs := []error{unlinkFile(s.outbox, AppliedName), unlinkFile(s.outbox, PolicyName), unlinkFile(s.outbox, ApprovalsName), syncDirFD(s.outbox, "outbox")}
	removed := 0
	for _, dir := range []string{LoginsDir, ClaimsDir, RecordsDir} {
		n, err := s.forgetReports(dir, maxListing)
		removed += n
		errs = append(errs, err)
	}
	fd, st, err := openDir(s.root, syncDir)
	switch {
	case errors.Is(err, unix.ENOENT):
		return removed, errors.Join(errs...)
	case err == nil:
		defer func() { _ = unix.Close(fd) }()
		err = checkDir(st, s.l.SyncUID, -1, syncDirMode)
	}
	if err != nil {
		return removed, errors.Join(append(errs, fmt.Errorf("%w: %s: %w", ErrLayout, syncDir, err))...)
	}
	for _, name := range []string{PostedLoginsName, PostedClaimsName, PostedRecordsName} {
		if err := unlinkFile(fd, name); err != nil {
			errs = append(errs, fmt.Errorf("spool: forget %s/%s: %w", syncDir, name, err))
		}
	}
	return removed, errors.Join(append(errs, syncDirFD(fd, syncDir))...)
}

func syncDirFD(dir int, name string) error {
	if err := unix.Fsync(dir); err != nil {
		return fmt.Errorf("spool: sync %s: %w", name, err)
	}
	return nil
}

// forgetReports removes every report of outbox/dir, the pending record copies included, and returns how many it removed.
// A directory with more than limit names is refused whole, since the reports past the listing would stay for the new
// tenant.
func (s *Spool) forgetReports(dir string, limit int) (int, error) {
	fd, err := s.openOptional(s.outbox, dir, s.l.SyncGID, OutboxMode)
	if fd < 0 || err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	names, more, err := listNames(fd, limit)
	switch {
	case err != nil:
		return 0, err
	case more:
		return 0, fmt.Errorf("%w: outbox/%s holds more than %d names, so its reports cannot all be removed", ErrLayout, dir, limit)
	}
	removed := 0
	var errs []error
	for _, n := range names {
		_, released := seqOf(n)
		if _, pending := pendingOf(n); !released && !pending {
			continue
		}
		if err := unlinkFile(fd, n); err != nil {
			errs = append(errs, fmt.Errorf("spool: forget %s/%s: %w", dir, n, err))
		} else {
			removed++
		}
	}
	return removed, errors.Join(append(errs, syncDirFD(fd, "outbox/"+dir))...)
}

// WriteStatus replaces status.json with st, whole or not at all. Apply calls it under the state lock as a run begins
// and as it ends, so that 2 writers never interleave.
func (s *Spool) WriteStatus(st Status) error {
	b, err := canon.Encode(&st)
	if err != nil {
		return fmt.Errorf("spool: %s: %w", StatusName, err)
	}
	return writeAtomic(s.root, StatusName, b, statusMode, s.l.RootUID, -1)
}

const statusMode = 0o644

// ReadSyncConfig is etc/sync.json as apply wrote it, and an error that Is os.ErrNotExist before the first write.
func (s *Spool) ReadSyncConfig() (SyncConfig, error) {
	fd, _, err := s.openChecked(s.root, etcDir, -1, etcMode)
	if err != nil {
		return SyncConfig{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	b, err := readRegular(fd, path.Base(SyncConfigName), s.l.RootUID, int64(syncConfigLimits.MaxBytes))
	if err != nil {
		return SyncConfig{}, fmt.Errorf("spool: %s: %w", SyncConfigName, err)
	}
	return decodeSyncConfig(b)
}
