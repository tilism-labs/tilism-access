//go:build unix

package spool

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/flock"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

const (
	AppliedName = "applied.json"
	LoginsDir   = "logins"
	ClaimsDir   = "claims"
	// RecordsDir holds the unsealed copies of the revocation records that a push gave the host, for sync to post.
	RecordsDir = "records"
	noncesName = "report-nonces.json"
	keepNonces = 2
	nonceLen   = 64
	// maxAhead is half the coordinator's report skew window of 10 minutes.
	maxAhead = 5 * 60
	// A login or a claim report is kept until it is reportKeepAge old or there are more than reportKeepFiles of them in
	// its directory, oldest first.
	reportKeepAge   = 7 * 24 * time.Hour
	reportKeepFiles = 256
	// KeptReports is reportKeepFiles for apply's login step, which writes no more reports than that in 1 run, so that the
	// prune removes none of a run's reports before sync can post it.
	KeptReports = reportKeepFiles
	maxListing  = 1 << 16
	lockPoll    = 20 * time.Millisecond
)

type nonceFile struct {
	Nonces []string `bundle:"nonces"`
	TS     int64    `bundle:"ts,omitempty"`
}

var nonceLimits = canon.Limits{MaxBytes: 1 << 10, MaxDepth: 2, MaxKey: 8, MaxString: nonceLen, MaxEntries: keepNonces, MaxValues: 8, MaxHeld: 4 << 10}

// decodeNonces is the 1 reader of the nonce file, which WriteApplied also runs on the bytes it is about to write, so
// that apply cannot write a nonce file that it would then refuse.
func decodeNonces(b []byte) (nonceFile, error) {
	return canon.DecodeChecked(b, nonceLimits, func(f nonceFile) error {
		for _, n := range f.Nonces {
			if len(n) != nonceLen || strings.Trim(n, "0123456789abcdef") != "" {
				return fmt.Errorf("a nonce is not %d lower-case hex characters", nonceLen)
			}
		}
		return nil
	})
}

// NewNonce is a fresh random 32 bytes as 64 lower-case hex characters, the form a sync proof names it in.
func NewNonce() (string, error) {
	var n [nonceLen / 2]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "", fmt.Errorf("spool: nonce: %w", err)
	}
	return hex.EncodeToString(n[:]), nil
}

func (s *Spool) readNonceFile() (nonceFile, error) {
	b, err := readRegular(s.state, noncesName, s.l.RootUID, int64(nonceLimits.MaxBytes))
	if errors.Is(err, os.ErrNotExist) {
		return nonceFile{}, nil
	}
	if err != nil {
		return nonceFile{}, fmt.Errorf("spool: state/%s: %w", noncesName, err)
	}
	f, err := decodeNonces(b)
	if err != nil {
		return nonceFile{}, fmt.Errorf("spool: state/%s: %w", noncesName, err)
	}
	return f, nil
}

// Nonces are the last report nonces, newest first, at most 2: a proof is accepted only for one of them.
func (s *Spool) Nonces() ([]string, error) {
	f, err := s.readNonceFile()
	return f.Nonces, err
}

// LockReports serializes the writers of reports, because NextTS through WriteApplied must not interleave, or a nonce is
// lost or a ts used twice. It waits for another holder only until ctx is done.
func (s *Spool) LockReports(ctx context.Context) (unlock func(), err error) {
	for {
		err := unix.Flock(s.state, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = flock.Unlock(s.state) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("spool: lock reports: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("spool: lock reports: %w", context.Cause(ctx))
		case <-time.After(lockPoll):
		}
	}
}

// NextTS is the ts for the next applied report, [TSAfter] the ts of the last one written.
func (s *Spool) NextTS(now int64) int64 {
	f, err := s.readNonceFile()
	if err != nil {
		return now
	}
	return TSAfter(now, f.TS)
}

// TSAfter is the ts for a report written at now after one at last: now, or 1 past last when that is not earlier, so each
// report's ts is strictly greater than the one before. A last ts more than maxAhead past now came from a clock that ran
// fast and would keep every report outside the coordinator's window, so now wins then.
func TSAfter(now, last int64) int64 {
	if last >= now && last-now <= maxAhead {
		return last + 1
	}
	return now
}

// WriteApplied makes nonce and ts durable in state/ and only then replaces outbox/applied.json with report, which must
// carry nonce and be signed, so a proof can never be asked for a nonce that apply did not keep. An unreadable nonce
// file is replaced, which costs the previous nonce and never stops reports. It refuses, before it writes anything, a
// nonce that the nonce file's reader would refuse.
func (s *Spool) WriteApplied(report []byte, nonce string, ts int64) error {
	prev, _ := s.Nonces()
	f := nonceFile{Nonces: []string{nonce}, TS: ts}
	for _, p := range prev {
		if len(f.Nonces) < keepNonces && p != nonce {
			f.Nonces = append(f.Nonces, p)
		}
	}
	b, err := canon.Encode(&f)
	if err == nil {
		_, err = decodeNonces(b)
	}
	if err != nil {
		return fmt.Errorf("spool: %s: %w", noncesName, err)
	}
	if err := writeAtomic(s.state, noncesName, b, 0o600, s.l.RootUID, -1); err != nil {
		return err
	}
	return writeAtomic(s.outbox, AppliedName, report, 0o640, s.l.RootUID, s.l.SyncGID)
}

func (s *Spool) WriteLogins(seq uint64, report []byte) error {
	return s.writeReport(LoginsDir, seq, report)
}

// WriteClaims writes outbox/claims/SEQ.json, which sync posts on its own cursor and apart from the logins, so that no
// reader mistakes a claim for a login.
func (s *Spool) WriteClaims(seq uint64, report []byte) error {
	return s.writeReport(ClaimsDir, seq, report)
}

// WriteRecord writes the revocation envelope e as outbox/records/SEQ.pending, numbered 1 above the highest copy there,
// for sync to post once [Spool.ReleaseRecords] makes it SEQ.json. A copy posted under an older applied document than
// the one that admitted its signer would be refused for good, so it waits until an applied report that covers it is
// sealed. The caller holds the reports lock, so that no other writer takes the same number.
func (s *Spool) WriteRecord(e wire.Envelope) error {
	if e.Kind != wire.KindRevocation {
		return fmt.Errorf("spool: outbox/%s takes revocation envelopes, not a %q one", RecordsDir, e.Kind)
	}
	raw, err := wire.Encode(e)
	if err != nil {
		return err
	}
	fd, err := s.ensureDir(s.outbox, RecordsDir, s.l.SyncGID, OutboxMode)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	names, more, err := listNames(fd, maxListing)
	if err != nil {
		return err
	}
	if more {
		return fmt.Errorf("%w: outbox/%s holds more than %d names, so the next number is not known", ErrLayout, RecordsDir, maxListing)
	}
	var highest uint64
	for _, n := range names {
		if seq, ok := seqOf(n); ok {
			highest = max(highest, seq)
		} else if seq, ok := pendingOf(n); ok {
			highest = max(highest, seq)
		}
	}
	return writeAtomic(fd, pendingName(highest+1), raw, 0o640, s.l.RootUID, s.l.SyncGID)
}

// ReleaseRecords makes each pending record copy one that sync posts, oldest first, by renaming SEQ.pending to SEQ.json.
// Call it after the applied report that covers the copies is sealed, with the reports lock held. It stops at the first
// rename that fails, because a copy released past an older one that stayed would sit below sync's cursor once sync has
// posted it.
func (s *Spool) ReleaseRecords() error {
	fd, err := s.openOptional(s.outbox, RecordsDir, s.l.SyncGID, OutboxMode)
	if fd < 0 || err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	names, more, err := listNames(fd, maxListing)
	if err != nil {
		return err
	}
	if more {
		return fmt.Errorf("%w: outbox/%s holds more than %d names, so its pending copies cannot all be released", ErrLayout, RecordsDir, maxListing)
	}
	var pending []uint64
	for _, n := range names {
		if seq, ok := pendingOf(n); ok {
			pending = append(pending, seq)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	slices.Sort(pending)
	var errs []error
	for _, seq := range pending {
		if err := renameIn(fd, pendingName(seq), seqName(seq)); err != nil {
			errs = append(errs, fmt.Errorf("spool: release %s: %w", pendingName(seq), err))
			break
		}
	}
	return errors.Join(append(errs, syncDirFD(fd, "outbox/"+RecordsDir))...)
}

func (s *Spool) writeReport(dir string, seq uint64, report []byte) error {
	fd, err := s.ensureDir(s.outbox, dir, s.l.SyncGID, OutboxMode)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return writeAtomic(fd, seqName(seq), report, 0o640, s.l.RootUID, s.l.SyncGID)
}

func seqName(seq uint64) string { return strconv.FormatUint(seq, 10) + ".json" }

// seqOf is the number of a report file name in the 1 spelling that seqName writes, and false for any other name.
func seqOf(name string) (uint64, bool) {
	seq, err := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
	return seq, err == nil && seqName(seq) == name
}

// LastSeq is the highest number in outbox/logins or outbox/claims (dir is [LoginsDir] or [ClaimsDir]), and 0 while the
// directory holds none. A directory with more names than this lists is an error, since its highest number is not known.
func (s *Spool) LastSeq(dir string) (uint64, error) {
	fd, err := s.openReports(dir)
	if fd < 0 || err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	names, more, err := listNames(fd, maxListing)
	if err != nil {
		return 0, err
	}
	if more {
		return 0, fmt.Errorf("%w: outbox/%s holds more than %d names, so its last report is not known", ErrLayout, dir, maxListing)
	}
	var highest uint64
	for _, n := range names {
		if seq, ok := seqOf(n); ok {
			highest = max(highest, seq)
		}
	}
	return highest, nil
}

// Report is the report numbered seq in outbox/logins or outbox/claims (dir is [LoginsDir] or [ClaimsDir]).
func (s *Spool) Report(dir string, seq uint64) (wire.Sealed, error) {
	fd, err := s.openReports(dir)
	if err != nil {
		return wire.Sealed{}, err
	}
	if fd < 0 {
		return wire.Sealed{}, fmt.Errorf("spool: outbox/%s/%s: %w", dir, seqName(seq), fs.ErrNotExist)
	}
	defer func() { _ = unix.Close(fd) }()
	return readSealed(fd, seqName(seq), s.l.RootUID)
}

// openReports opens outbox/logins or outbox/claims, and gives -1 while it is not there.
func (s *Spool) openReports(dir string) (int, error) {
	if dir != LoginsDir && dir != ClaimsDir {
		return -1, fmt.Errorf("spool: %q is not a directory of login or claim reports", dir)
	}
	return s.openOptional(s.outbox, dir, s.l.SyncGID, OutboxMode)
}

// pendingName is the file name of the record copy numbered seq before [Spool.ReleaseRecords] makes it seqName(seq).
// Every reader of a numbered directory goes by seqOf, which refuses it, so no sync reader or prune sees a pending copy.
func pendingName(seq uint64) string { return strconv.FormatUint(seq, 10) + ".pending" }

func pendingOf(name string) (uint64, bool) {
	seq, err := strconv.ParseUint(strings.TrimSuffix(name, ".pending"), 10, 64)
	return seq, err == nil && pendingName(seq) == name
}

// PruneLogins removes the login reports that are 7 days old, and then the oldest while more than 256 remain, so that a
// host that was offline for long loses its oldest reports and not its newest. Only files named SEQ.json count.
func (s *Spool) PruneLogins(now time.Time) error {
	_, err := s.pruneReports(LoginsDir, now, reportKeepAge, reportKeepFiles)
	return err
}

func (s *Spool) PruneClaims(now time.Time) error {
	_, err := s.pruneReports(ClaimsDir, now, reportKeepAge, reportKeepFiles)
	return err
}

// PruneRecords removes the oldest record copies while more than 256 remain, and no copy for its age, since a copy waits
// for the coordinator however long it is down. Pending copies are no part of the count and are never removed.
func (s *Spool) PruneRecords() (int, error) {
	return s.pruneReports(RecordsDir, time.Time{}, 0, reportKeepFiles)
}

// pruneReports removes the files of dir that are more than maxAge old at now, unless maxAge is 0, and then the oldest
// while more than maxFiles remain. The highest number stays whatever its age, because apply's login step numbers on from
// it ([Spool.LastSeq]) and would otherwise write that number again with other bytes.
func (s *Spool) pruneReports(dir string, now time.Time, maxAge time.Duration, maxFiles int) (int, error) {
	fd, err := s.openOptional(s.outbox, dir, s.l.SyncGID, OutboxMode)
	if fd < 0 || err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	names, _, err := listNames(fd, maxListing)
	if err != nil {
		return 0, err
	}
	type report struct {
		seq  uint64
		name string
		at   time.Time
	}
	var reports []report
	for _, n := range names {
		seq, ok := seqOf(n)
		var st unix.Stat_t
		if !ok || unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		reports = append(reports, report{seq, n, time.Unix(st.Mtim.Unix())})
	}
	slices.SortFunc(reports, func(a, b report) int { return cmp.Compare(a.seq, b.seq) })
	var errs []error
	removed := 0
	remove := func(l report) {
		if err := unlinkFile(fd, l.name); err != nil {
			errs = append(errs, fmt.Errorf("spool: prune %s/%s: %w", dir, l.name, err))
		} else {
			removed++
		}
	}
	var live []report
	for i, l := range reports {
		if maxAge > 0 && i < len(reports)-1 && now.Sub(l.at) > maxAge {
			remove(l)
		} else {
			live = append(live, l)
		}
	}
	for ; len(live) > maxFiles; live = live[1:] {
		remove(live[0])
	}
	return removed, errors.Join(errs...)
}

// SweepTemps removes the temporary files that a writer's crash left in state/, the outbox and its queues, and etc/.
// Call it with the reports lock held and no other writer live, as a run starts, because it removes every file named as
// writeAtomic names its temporaries, including one that a live writer is about to rename.
func (s *Spool) SweepTemps() error {
	fds := []int{s.state, s.outbox}
	for _, d := range []struct {
		parent int
		name   string
		gid    int
		mode   uint32
	}{{s.outbox, LoginsDir, s.l.SyncGID, OutboxMode}, {s.outbox, ClaimsDir, s.l.SyncGID, OutboxMode},
		{s.outbox, RecordsDir, s.l.SyncGID, OutboxMode}, {s.root, etcDir, -1, etcMode}} {
		fd, err := s.openOptional(d.parent, d.name, d.gid, d.mode)
		if err != nil {
			return err
		}
		if fd >= 0 {
			defer func() { _ = unix.Close(fd) }()
			fds = append(fds, fd)
		}
	}
	var errs []error
	for _, fd := range fds {
		names, _, err := listNames(fd, maxListing)
		if err != nil {
			errs = append(errs, err)
		}
		for _, n := range names {
			if isTemp(n) {
				if err := unlinkFile(fd, n); err != nil {
					errs = append(errs, fmt.Errorf("spool: sweep %s: %w", n, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}
