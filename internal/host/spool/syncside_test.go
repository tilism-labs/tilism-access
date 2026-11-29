//go:build unix

package spool

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/flock/flocktest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func (f *fixture) withSyncDir(t *testing.T) *fixture {
	t.Helper()
	if err := os.Mkdir(f.path("sync"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path("sync"), syncDirMode)
	return f
}

func (f *fixture) openSync(t *testing.T) *SyncSide {
	t.Helper()
	s, err := OpenSync(f.base, f.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func sealed(t *testing.T, payload string) []byte {
	t.Helper()
	raw, err := wire.EncodeSealed(wire.Sealed{Payload: []byte(payload), Sig: []byte("sig of " + payload)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOpenSyncRefusesASpoolThatIsNotAsInstalled(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, f *fixture)
	}{
		{"an inbox that sync's group may list", func(t *testing.T, f *fixture) { chmod(t, f.path("inbox"), 0o1770) }},
		{"an inbox that is a link to a good one", func(t *testing.T, f *fixture) {
			if err := os.Rename(f.path("inbox"), f.path("outside", "inbox")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.path("outside", "inbox"), f.path("inbox")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a sync directory that others may read", func(t *testing.T, f *fixture) { chmod(t, f.path("sync"), 0o755) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t).withSyncDir(t)
			c.setup(t, f)
			if s, err := OpenSync(f.base, f.l); !errors.Is(err, ErrLayout) {
				if s != nil {
					s.Close()
				}
				t.Errorf("OpenSync gave %v, want ErrLayout", err)
			}
		})
	}
}

func TestSyncSideReadsTheReportsThatApplyWrote(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	a := f.open(t)
	for _, err := range []error{a.WriteApplied(sealed(t, "applied"), newNonce(t), 1), a.WriteLogins(3, sealed(t, "login 3")),
		a.WriteLogins(1, sealed(t, "login 1")), a.WriteClaims(2, sealed(t, "claim 2"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	write(t, f.path("outbox", LoginsDir, "01.json"), sealed(t, "stray"))
	s := f.openSync(t)
	if got, err := s.Applied(); err != nil || string(got.Payload) != "applied" || string(got.Sig) != "sig of applied" {
		t.Errorf("Applied gave %q and %q, %v", got.Payload, got.Sig, err)
	}
	for dir, want := range map[string][]uint64{LoginsDir: {1, 3}, ClaimsDir: {2}} {
		if got, err := s.Reports(dir); err != nil || !slices.Equal(got, want) {
			t.Errorf("Reports(%s) gave %v, %v; want %v", dir, got, err, want)
		}
	}
	if got, err := s.Report(LoginsDir, 3); err != nil || string(got.Payload) != "login 3" {
		t.Errorf("Report(logins, 3) gave %q, %v", got.Payload, err)
	}
	if err := a.WriteRecord(record(t, "a record")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Reports(RecordsDir); err != nil || len(got) != 0 {
		t.Errorf("Reports(records) gave %v, %v before the copy was released; want none", got, err)
	}
	if err := a.ReleaseRecords(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Record(1); err != nil || string(got.Object) != "a record" || got.Kind != wire.KindRevocation {
		t.Errorf("Record(1) gave %q as %s, %v", got.Object, got.Kind, err)
	}
}

func TestSyncSideRefusesAFileThatApplyDidNotWrite(t *testing.T) {
	for _, c := range []struct {
		name string
		read func(t *testing.T, f *fixture, s *SyncSide) error
		is   error
	}{
		{"applied.json is a link to a good report", func(t *testing.T, f *fixture, s *SyncSide) error {
			write(t, f.path("outside", "applied.json"), sealed(t, "applied"))
			if err := os.Symlink(f.path("outside", "applied.json"), f.path("outbox", AppliedName)); err != nil {
				t.Fatal(err)
			}
			_, err := s.Applied()
			return err
		}, RefusedSymlink},
		{"applied.json is not a sealed report", func(t *testing.T, f *fixture, s *SyncSide) error {
			write(t, f.path("outbox", AppliedName), []byte("report"))
			_, err := s.Applied()
			return err
		}, wire.ErrSealed},
		{"a report directory is a link to a good one", func(t *testing.T, f *fixture, s *SyncSide) error {
			if err := os.Mkdir(f.path("outside", LoginsDir), 0o700); err != nil {
				t.Fatal(err)
			}
			chmod(t, f.path("outside", LoginsDir), OutboxMode)
			write(t, f.path("outside", LoginsDir, "1.json"), sealed(t, "login 1"))
			if err := os.Symlink(f.path("outside", LoginsDir), f.path("outbox", LoginsDir)); err != nil {
				t.Fatal(err)
			}
			_, err := s.Reports(LoginsDir)
			return err
		}, ErrLayout},
		{"a record copy is a grants envelope", func(t *testing.T, f *fixture, s *SyncSide) error {
			if err := f.open(t).WriteRecord(record(t, "a record")); err != nil {
				t.Fatal(err)
			}
			if err := f.open(t).ReleaseRecords(); err != nil {
				t.Fatal(err)
			}
			write(t, f.path("outbox", RecordsDir, "1.json"), envelope(t, build))
			_, err := s.Record(1)
			return err
		}, wire.ErrEnvelope},
		{"sync.json is a link to a good config", func(t *testing.T, f *fixture, s *SyncSide) error {
			if err := f.open(t).WriteSyncConfig(goodSyncConfig); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(f.path(SyncConfigName), f.path("outside", "sync.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.path("outside", "sync.json"), f.path(SyncConfigName)); err != nil {
				t.Fatal(err)
			}
			_, err := s.SyncConfig()
			return err
		}, RefusedSymlink},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t).withSyncDir(t)
			if err := c.read(t, f, f.openSync(t)); !errors.Is(err, c.is) {
				t.Errorf("the read gave %v, want %v", err, c.is)
			}
		})
	}
}

func TestSyncSideKeepsItsOwnFilesInSyncsDirectory(t *testing.T) {
	s := newFixture(t).withSyncDir(t).openSync(t)
	if err := s.WriteOwn(SyncKeyName, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadOwn(SyncKeyName, 16); err != nil || string(got) != "key" {
		t.Errorf("ReadOwn gave %q, %v", got, err)
	}
	for _, name := range []string{"", "../outbox/applied.json", ".key.0123456789abcdef"} {
		if err := s.WriteOwn(name, []byte("x"), 0o600); !errors.Is(err, ErrOwnName) {
			t.Errorf("WriteOwn(%q) gave %v, want ErrOwnName", name, err)
		}
	}
}

func TestDeliverHandsApplyEachStagedEnvelopeWhole(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	s := f.openSync(t)
	want := []wire.Envelope{
		{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document"), Sigs: [][]byte{[]byte("sig")}},
		{Build: build, Kind: wire.KindSync, Object: []byte("a proof"), Sigs: [][]byte{[]byte("its sig")}},
	}
	var staged []Staged
	for _, e := range want {
		st, err := s.Stage(e)
		if err != nil {
			t.Fatal(err)
		}
		staged = append(staged, st)
	}
	if len(f.names(t, "inbox")) != 0 {
		t.Fatal("a staged envelope is in the inbox before Deliver")
	}
	if n, err := s.Deliver(staged); n != 2 || err != nil {
		t.Fatalf("Deliver gave %d, %v", n, err)
	}
	res, err := f.open(t).Drain(build)
	if err != nil || len(res.Items) != 2 {
		t.Fatalf("the drain read %d items, %v", len(res.Items), err)
	}
	for _, w := range want {
		if !slices.ContainsFunc(res.Items, func(e wire.Envelope) bool {
			return e.Kind == w.Kind && bytes.Equal(e.Object, w.Object) && bytes.Equal(e.Sigs[0], w.Sigs[0])
		}) {
			t.Errorf("the drain did not read the %s envelope as staged", w.Kind)
		}
	}
	if left := f.names(t, "sync"); !slices.Equal(left, []string{deliveredName}) {
		t.Errorf("sync/ holds %v, want only the record of the batch", left)
	}
}

func TestInboxDrainedSeesADeliveredPolicyOrRequestFile(t *testing.T) {
	for _, c := range []struct {
		name     string
		requests int
		prefix   string
	}{
		{"a policy file", 0, PolicyPrefix},
		{"a request file", wire.RequestFiles, RequestPrefix},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t).withSyncDir(t)
			s := f.openSync(t)
			var staged []Staged
			for i := range wire.MaxFiles + wire.PolicyFiles + wire.MaxMarkers + c.requests {
				e := wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document")}
				switch {
				case i >= wire.MaxFiles+wire.PolicyFiles+wire.MaxMarkers:
					e = wire.Envelope{Build: build, Kind: wire.KindRequest, Object: []byte("a request document"), Sigs: [][]byte{[]byte("s")}}
				case i >= wire.MaxFiles:
					e = wire.Envelope{Build: build, Kind: wire.KindPolicy, Object: []byte("a policy document"), Version: uint64(i)}
				}
				st, err := s.Stage(e)
				if err != nil {
					t.Fatal(err)
				}
				staged = append(staged, st)
			}
			if n, err := s.Deliver(staged); n != len(staged) || err != nil {
				t.Fatalf("Deliver gave %d, %v", n, err)
			}
			record, err := s.ReadOwn(deliveredName, deliveredLimit)
			if err != nil {
				t.Fatal(err)
			}
			names := strings.Split(string(record), "\n")
			last := names[len(names)-1]
			if len(names) != len(staged) || !strings.HasPrefix(last, c.prefix) {
				t.Fatalf("the record names %d files, the last %q; want %d, the last starting with %q", len(names), last, len(staged), c.prefix)
			}
			for _, name := range names[:len(names)-1] {
				if err := os.Remove(f.path("inbox", name)); err != nil {
					t.Fatal(err)
				}
			}
			if drained, err := s.InboxDrained(); drained || err != nil {
				t.Errorf("InboxDrained = %v, %v while %s is in the inbox; want false", drained, err, last)
			}
			if err := os.Remove(f.path("inbox", last)); err != nil {
				t.Fatal(err)
			}
			if drained, err := s.InboxDrained(); !drained || err != nil {
				t.Errorf("InboxDrained = %v, %v with the inbox empty; want true", drained, err)
			}
		})
	}
}

func TestDeliverThatFailsLeavesNothingStaged(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	s := f.openSync(t)
	st, err := s.Stage(wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document")})
	if err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path("inbox"), 0o1500)
	t.Cleanup(func() { chmod(t, f.path("inbox"), InboxMode) })
	if n, err := s.Deliver([]Staged{st}); n != 0 || err == nil {
		t.Fatalf("Deliver into an inbox it may not write gave %d, %v", n, err)
	}
	if left := f.names(t, "sync"); !slices.Equal(left, []string{deliveredName}) {
		t.Errorf("sync/ holds %v, want only the record of the batch", left)
	}
}

func TestSweepOwnRemovesOnlyWhatACrashLeft(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	s := f.openSync(t)
	if _, err := s.Stage(wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("a grants document")}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOwn(SyncKeyName, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, f.path("sync", ".hidden"), []byte("not ours to sweep"))
	if err := s.SweepOwn(); err != nil {
		t.Fatal(err)
	}
	if got := f.names(t, "sync"); !slices.Equal(got, []string{".hidden", SyncKeyName}) {
		t.Errorf("sync/ holds %v after the sweep", got)
	}
}

func TestOpenSyncRefusesASecondSyncWhileTheFirstHoldsTheSpool(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	first := f.openSync(t)
	if s, err := OpenSync(f.base, f.l); !errors.Is(err, ErrSyncRunning) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("a second OpenSync gave %v, want ErrSyncRunning", err)
	}
	first.Close()
	f.openSync(t)
}

func TestCloseEndsTheSyncLockWhileAnotherDescriptorSharesTheDirectory(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	first := f.openSync(t)
	flocktest.ShareLock(t, f.path("sync"))
	first.Close()
	if s, err := OpenSync(f.base, f.l); err != nil {
		t.Fatalf("OpenSync after Close, with a copy of the descriptor still open = %v, want the lock", err)
	} else {
		s.Close()
	}
}

func TestRefreshReadsAnOutboxThatWasMadeAgain(t *testing.T) {
	f := newFixture(t).withSyncDir(t)
	if err := f.open(t).WriteApplied(sealed(t, "old"), newNonce(t), 1); err != nil {
		t.Fatal(err)
	}
	s := f.openSync(t)
	if err := os.Rename(f.path("outbox"), f.path("outside", "outbox")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.path("outbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, f.path("outbox"), OutboxMode)
	if err := f.open(t).WriteApplied(sealed(t, "new"), newNonce(t), 2); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Applied(); err != nil || string(got.Payload) != "new" {
		t.Errorf("Applied after Refresh gave %q, %v; want the report in the new outbox", got.Payload, err)
	}
}
