//go:build unix

package spool

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func TestForgetPostedRemovesTheReportsAndSyncsCursorsAndNothingElse(t *testing.T) {
	f := newFixture(t)
	syncDirWith(t, f, "ssh-ed25519 AAAA sync\n")
	sp := f.open(t)
	report := sealedReport(t)
	if err := sp.WriteApplied(report, newNonce(t), 1); err != nil {
		t.Fatal(err)
	}
	for _, put := range []func(uint64, []byte) error{sp.WriteLogins, sp.WriteClaims} {
		if err := put(3, report); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{PostedLoginsName, PostedClaimsName} {
		write(t, f.path("sync", name), []byte("3"))
	}
	if err := sp.WritePolicyHeld(PolicyHeld{Version: 2}); err != nil {
		t.Fatal(err)
	}
	if err := sp.WriteApprovals(Approvals{}); err != nil {
		t.Fatal(err)
	}
	write(t, f.path("outbox", LoginsDir, "notes"), []byte("not a report"))
	for _, release := range []bool{true, false} {
		if err := sp.WriteRecord(record(t, "a record")); err != nil {
			t.Fatal(err)
		}
		if release {
			if err := sp.ReleaseRecords(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := sp.ForgetPosted(); n != 4 || err != nil {
		t.Fatalf("ForgetPosted = %d, %v; want the 2 reports, the released copy and the pending one removed", n, err)
	}
	for dir, want := range map[string][]string{"outbox": {ClaimsDir, LoginsDir, RecordsDir}, "outbox/" + LoginsDir: {"notes"}, "outbox/" + ClaimsDir: nil,
		"outbox/" + RecordsDir: nil, "sync": {FetcherKeyName}} {
		if got := f.names(t, dir); !slices.Equal(got, want) {
			t.Errorf("%s holds %q, want %q", dir, got, want)
		}
	}
	for _, name := range []string{PolicyName, ApprovalsName} {
		if _, err := os.Stat(f.path("outbox", name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("outbox/%s is still there: %v", name, err)
		}
	}
	if _, err := os.Stat(f.path("state", noncesName)); err != nil {
		t.Errorf("the nonce file went too: %v", err)
	}
}

func TestForgetReportsRefusesAQueueLongerThanItListsAndRemovesNothing(t *testing.T) {
	f := newFixture(t)
	sp := f.open(t)
	for _, seq := range []uint64{1, 2} {
		if err := sp.WriteLogins(seq, sealedReport(t)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := sp.forgetReports(LoginsDir, 1); n != 0 || !errors.Is(err, ErrLayout) {
		t.Errorf("forgetReports over a cut listing = %d, %v; want 0 and ErrLayout", n, err)
	}
	if got := f.names(t, "outbox/"+LoginsDir); len(got) != 2 {
		t.Errorf("outbox/%s holds %q, want both reports", LoginsDir, got)
	}
}

func sealedReport(t *testing.T) []byte {
	t.Helper()
	b, err := wire.EncodeSealed(wire.Sealed{Payload: []byte("{}"), Sig: []byte("sig")})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
