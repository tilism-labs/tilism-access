//go:build unix

package spool

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func newNonce(t *testing.T) string {
	t.Helper()
	n, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWriteAppliedKeepsTheLastTwoNoncesAndEachReportWhole(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	var nonces [3]string
	for i := range nonces {
		n := newNonce(t)
		nonces[i] = n
		if err := s.WriteApplied([]byte("report "+n), n, s.NextTS(100)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Nonces(); err != nil || !slices.Equal(got, []string{nonces[2], nonces[1]}) {
		t.Errorf("nonces %v, %v; want the last two, newest first", got, err)
	}
	if b, err := os.ReadFile(f.path("outbox", AppliedName)); err != nil || string(b) != "report "+nonces[2] {
		t.Errorf("applied.json holds %q, %v", b, err)
	}
	var st unix.Stat_t
	if err := unix.Stat(f.path("outbox", AppliedName), &st); err != nil || st.Mode&0o7777 != 0o640 || int(st.Gid) != f.l.SyncGID {
		t.Errorf("applied.json is mode %#o, group %d, %v", st.Mode&0o7777, st.Gid, err)
	}
	if got := f.names(t, "outbox"); !slices.Equal(got, []string{AppliedName}) {
		t.Errorf("the outbox holds %v, so a temporary file was left", got)
	}
}

func TestNextTSIsStrictlyAfterTheLastReportUnlessThatClockRanFast(t *testing.T) {
	s := newFixture(t).open(t)
	if got := s.NextTS(100); got != 100 {
		t.Fatalf("with no report written, ts is %d", got)
	}
	if err := s.WriteApplied([]byte("r"), newNonce(t), 100); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ now, want int64 }{
		{100, 101},
		{50, 101},
		{500, 500},
		{100 - maxAhead - 1, 100 - maxAhead - 1},
	} {
		if got := s.NextTS(c.now); got != c.want {
			t.Errorf("NextTS(%d) is %d, want %d", c.now, got, c.want)
		}
	}
}

func TestWriteAppliedFailsBeforeOrWithoutLeavingATemporaryFile(t *testing.T) {
	for _, c := range []struct {
		name, blocked string
		wantOutbox    []string
	}{
		{"a nonce file that cannot be replaced writes no report", "state/" + noncesName, nil},
		{"a report that cannot be replaced leaves no temporary file", "outbox/" + AppliedName, []string{AppliedName}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if err := os.MkdirAll(f.path(c.blocked), 0o700); err != nil {
				t.Fatal(err)
			}
			write(t, f.path(c.blocked, "x"), nil)
			if err := f.open(t).WriteApplied([]byte("r"), newNonce(t), 1); err == nil {
				t.Fatal("WriteApplied succeeded")
			}
			if got := f.names(t, "outbox"); !slices.Equal(got, c.wantOutbox) {
				t.Errorf("the outbox holds %v, want %v", got, c.wantOutbox)
			}
			for _, n := range slices.Concat(f.names(t, "outbox"), f.names(t, "state")) {
				if strings.HasPrefix(n, ".") {
					t.Errorf("the temporary file %s was left", n)
				}
			}
		})
	}
}

func TestWriteAppliedRefusesANonceThatTheNonceFilesReaderWouldRefuse(t *testing.T) {
	for name, nonce := range map[string]string{
		"an empty nonce":        "",
		"a nonce in upper case": strings.Repeat("A", nonceLen),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if err := f.open(t).WriteApplied([]byte("r"), nonce, 1); err == nil {
				t.Error("WriteApplied accepted the nonce")
			}
			if got := slices.Concat(f.names(t, "outbox"), f.names(t, "state")); len(got) != 0 {
				t.Errorf("a refused nonce left %v", got)
			}
		})
	}
}

// A file size limit makes the second write of a long report fail with EFBIG. The limit is held for the 1 call only,
// because it applies to the whole process.
func TestWriteAtomicReturnsAFailedWriteAndLeavesNoTemporaryFile(t *testing.T) {
	signal.Ignore(unix.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
	f := newFixture(t)
	s := f.open(t)
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	err := func() error {
		defer func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) }()
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 16, Max: old.Max}); err != nil {
			t.Fatal(err)
		}
		return writeAtomic(s.outbox, AppliedName, make([]byte, 64), 0o640, f.l.RootUID, -1)
	}()
	if !errors.Is(err, unix.EFBIG) || len(f.names(t, "outbox")) != 0 {
		t.Errorf("writeAtomic gave %v and the outbox holds %v, want EFBIG and nothing", err, f.names(t, "outbox"))
	}
}

func TestWriteAtomicRefusesAModeWithABitOtherThanThePermissionBitsAndWritesNothing(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	if err := writeAtomic(s.outbox, AppliedName, []byte("{}"), 0o4640, f.l.RootUID, -1); err == nil || len(f.names(t, "outbox")) != 0 {
		t.Errorf("writeAtomic gave %v and the outbox holds %v, want a refusal and nothing", err, f.names(t, "outbox"))
	}
}

func TestSweepTempsRemovesWhatACrashLeftAndNothingElse(t *testing.T) {
	const temp = ".applied.json.0123456789abcdef"
	f := newFixture(t)
	s := f.open(t)
	if err := s.WriteLogins(1, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteClaims(1, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteRecord(record(t, "a record")); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteSyncConfig(goodSyncConfig); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"state", "outbox", "outbox/" + LoginsDir, "outbox/" + ClaimsDir, "outbox/" + RecordsDir, etcDir}
	for _, d := range dirs {
		write(t, f.path(d, temp), []byte("partial"))
	}
	decoys := []string{".5.json.0", ".hidden", ".applied.json.0123456789ABCDEF", ".applied.json.0123456789abcde"}
	for _, n := range decoys {
		write(t, f.path("outbox", n), nil)
	}
	if err := s.SweepTemps(); err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if slices.Contains(f.names(t, d), temp) {
			t.Errorf("%s still holds %s", d, temp)
		}
	}
	if got := f.names(t, "outbox"); !slices.Equal(got, []string{".5.json.0", ".applied.json.0123456789ABCDEF", ".applied.json.0123456789abcde", ".hidden", ClaimsDir, LoginsDir, RecordsDir}) {
		t.Errorf("the outbox holds %v, want its decoys, claims, logins and records", got)
	}
	if err := newFixture(t).open(t).SweepTemps(); err != nil {
		t.Errorf("a spool with no logins or etc directory gave %v", err)
	}
}

func TestMaxAheadIsHalfTheCoordinatorsReportWindow(t *testing.T) {
	if got := 2 * time.Duration(maxAhead) * time.Second; got != hostreport.ClockWindow {
		t.Errorf("twice maxAhead is %v, and hostreport.ClockWindow is %v", got, hostreport.ClockWindow)
	}
}

func TestWriteAppliedReplacesAnUnreadableNonceFile(t *testing.T) {
	f := newFixture(t)
	write(t, f.path("state", noncesName), []byte("{"))
	s := f.open(t)
	n := newNonce(t)
	if err := s.WriteApplied([]byte("r"), n, 1); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Nonces(); err != nil || !slices.Equal(got, []string{n}) {
		t.Errorf("nonces %v, %v", got, err)
	}
}

func TestLockReportsExcludesAnotherHolderUntilUnlockedAndStopsWaitingWhenCancelled(t *testing.T) {
	f := newFixture(t)
	s, other := f.open(t), f.open(t)
	unlock, err := s.LockReports(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	waited := make(chan error, 1)
	go func() {
		_, err := other.LockReports(ctx)
		waited <- err
	}()
	select {
	case err := <-waited:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a second writer gave %v while the lock was held, want its context's deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a second writer was still waiting 5 seconds after its context ended")
	}
	unlock()
	unlockOther, err := other.LockReports(t.Context())
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	unlockOther()
}

func TestWriteReportMakesItsDirectoryAsInstalledAndRefusesAnyOther(t *testing.T) {
	umask077(t)
	for _, c := range []struct {
		dir   string
		write func(*Spool, uint64, []byte) error
	}{{LoginsDir, (*Spool).WriteLogins}, {ClaimsDir, (*Spool).WriteClaims}} {
		t.Run(c.dir, func(t *testing.T) {
			f := newFixture(t)
			s := f.open(t)
			if err := c.write(s, 7, []byte("report")); err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Stat(f.path("outbox", c.dir), &st); err != nil || st.Mode&0o7777 != OutboxMode || int(st.Gid) != f.l.SyncGID {
				t.Fatalf("%s is mode %#o, group %d, %v", c.dir, st.Mode&0o7777, st.Gid, err)
			}
			if b, err := os.ReadFile(f.path("outbox", c.dir, "7.json")); err != nil || string(b) != "report" {
				t.Fatalf("7.json holds %q, %v", b, err)
			}
			chmod(t, f.path("outbox", c.dir), 0o770)
			if err := c.write(s, 8, nil); !errors.Is(err, ErrLayout) {
				t.Errorf("a %s directory that sync may write gave %v, want ErrLayout", c.dir, err)
			}
		})
	}
}

func TestPruneClaimsAppliesTheRetentionToClaimsAndLeavesLoginsAlone(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	for _, w := range []struct {
		dir   string
		write func(uint64, []byte) error
	}{{LoginsDir, s.WriteLogins}, {ClaimsDir, s.WriteClaims}} {
		for _, seq := range []uint64{1, 2} {
			if err := w.write(seq, nil); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(f.path("outbox", w.dir, seqName(seq)), old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.PruneClaims(now); err != nil {
		t.Fatal(err)
	}
	if c, l := f.names(t, "outbox/"+ClaimsDir), f.names(t, "outbox/"+LoginsDir); !slices.Equal(c, []string{"2.json"}) || !slices.Equal(l, []string{"1.json", "2.json"}) {
		t.Errorf("after PruneClaims claims hold %v and logins hold %v; want the old claim gone and the old logins left to PruneLogins", c, l)
	}
}

func TestPruneLoginsRemovesWhatIsOldThenTheOldestBeyondTheCount(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name     string
		ages     map[string]time.Duration
		maxFiles int
		want     []string
	}{
		{"a report over 7 days old goes and one of 6 days stays", map[string]time.Duration{"1.json": 8 * 24 * time.Hour, "2.json": 6 * 24 * time.Hour}, 256, []string{"2.json"}},
		{"the highest number stays whatever its age", map[string]time.Duration{"1.json": 9 * 24 * time.Hour, "2.json": 8 * 24 * time.Hour}, 256, []string{"2.json"}},
		{"the lowest sequence numbers go past the count", map[string]time.Duration{"9.json": 0, "10.json": 0, "11.json": 0, "100.json": 0}, 2, []string{"100.json", "11.json"}},
		{"only files named SEQ.json count", map[string]time.Duration{"1.json": 0, "01.json": 100 * 24 * time.Hour, "x.json": 100 * 24 * time.Hour, ".5.json.0": 100 * 24 * time.Hour}, 1, []string{".5.json.0", "01.json", "1.json", "x.json"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := f.open(t)
			if err := s.WriteLogins(0, nil); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(f.path("outbox", LoginsDir, "0.json")); err != nil {
				t.Fatal(err)
			}
			for name, age := range c.ages {
				write(t, f.path("outbox", LoginsDir, name), nil)
				if err := os.Chtimes(f.path("outbox", LoginsDir, name), now.Add(-age), now.Add(-age)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.pruneReports(LoginsDir, now, reportKeepAge, c.maxFiles); err != nil {
				t.Fatal(err)
			}
			if got := f.names(t, "outbox/"+LoginsDir); !slices.Equal(got, c.want) {
				t.Errorf("%v remain, want %v", got, c.want)
			}
		})
	}
	if err := newFixture(t).open(t).PruneLogins(now); err != nil {
		t.Errorf("an outbox with no logins directory gave %v", err)
	}
}

func record(t *testing.T, object string) wire.Envelope {
	t.Helper()
	return wire.Envelope{Build: build, Kind: wire.KindRevocation, Object: []byte(object), Sigs: [][]byte{[]byte("sig")}}
}

func TestWriteRecordWritesAPendingCopyAboveTheHighestAndOnlyARevocation(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	if err := s.WriteRecord(record(t, "first")); err != nil {
		t.Fatal(err)
	}
	write(t, f.path("outbox", RecordsDir, "7.json"), nil)
	write(t, f.path("outbox", RecordsDir, "9.pending"), nil)
	write(t, f.path("outbox", RecordsDir, "x.json"), nil)
	if err := s.WriteRecord(record(t, "second")); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	raw, err := os.ReadFile(f.path("outbox", RecordsDir, "10.pending"))
	if e, perr := wire.Parse(raw); err != nil || perr != nil || string(e.Object) != "second" || e.Kind != wire.KindRevocation {
		t.Errorf("10.pending holds %q (%v), parsed %v", raw, err, perr)
	}
	if err := unix.Stat(f.path("outbox", RecordsDir, "10.pending"), &st); err != nil || st.Mode&0o7777 != 0o640 || int(st.Gid) != f.l.SyncGID {
		t.Errorf("10.pending is mode %#o, group %d, %v", st.Mode&0o7777, st.Gid, err)
	}
	grants := record(t, "a grants document")
	grants.Kind = wire.KindGrants
	if err := s.WriteRecord(grants); err == nil || len(f.names(t, "outbox/"+RecordsDir)) != 5 {
		t.Errorf("a grants envelope gave %v and the directory holds %v; want a refusal and the 5 files that were there", err, f.names(t, "outbox/"+RecordsDir))
	}
}

func TestReleaseRecordsRenamesEachPendingCopyToItsNumberAndIsIdempotent(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	for _, object := range []string{"a", "b", "c"} {
		if err := s.WriteRecord(record(t, object)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, f.path("outbox", RecordsDir, "x.pending"), nil)
	for range 2 {
		if err := s.ReleaseRecords(); err != nil {
			t.Fatal(err)
		}
		if got, want := f.names(t, "outbox/"+RecordsDir), []string{"1.json", "2.json", "3.json", "x.pending"}; !slices.Equal(got, want) {
			t.Fatalf("the records directory holds %v, want %v", got, want)
		}
	}
	raw, err := os.ReadFile(f.path("outbox", RecordsDir, "2.json"))
	if e, perr := wire.Parse(raw); err != nil || perr != nil || string(e.Object) != "b" {
		t.Errorf("2.json holds %q (%v), parsed %v; want the second copy", raw, err, perr)
	}
}

func TestPruneRecordsKeepsTheNewest256ReleasedCopiesWhateverTheirAge(t *testing.T) {
	f := newFixture(t)
	s := f.open(t)
	old := time.Now().Add(-30 * 24 * time.Hour)
	for i := range reportKeepFiles + 1 {
		if err := s.WriteRecord(record(t, "record")); err != nil {
			t.Fatal(err)
		}
		if err := s.ReleaseRecords(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f.path("outbox", RecordsDir, seqName(uint64(i+1))), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.WriteRecord(record(t, "pending")); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneRecords(); n != 1 || err != nil {
		t.Fatalf("PruneRecords = %d, %v; want 1 removed", n, err)
	}
	got := f.names(t, "outbox/"+RecordsDir)
	if len(got) != reportKeepFiles+1 || slices.Contains(got, "1.json") || !slices.Contains(got, "2.json") || !slices.Contains(got, "257.json") || !slices.Contains(got, "258.pending") {
		t.Errorf("%d names remain, 1.json among them: %v; want 256 copies with 2.json and 257.json and without 1.json, and 258.pending", len(got), slices.Contains(got, "1.json"))
	}
}

func TestNewNonceIs64LowerCaseHexCharacters(t *testing.T) {
	a, b := newNonce(t), newNonce(t)
	if a == b || len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Errorf("nonces %q and %q", a, b)
	}
}
