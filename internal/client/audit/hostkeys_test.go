package audit

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policyarchive/archivetest"
)

func TestARunAsksToKeepTheKeyDocumentThatVerifiedOverTheKeptOne(t *testing.T) {
	older := keptKeyDocAged(t, covHost, 2*day)
	record := &fakeHostKeys{}
	_, _, _ = runCoverage(t, covInput{kept: older, keys: record, applied: &appliedSpec{age: hour, proof: true}})
	if got := record.saved[covHost]; got == nil || got.Floor <= older.Floor {
		t.Errorf("the run asked to keep %+v over a floor of %d, want a document above it", got, older.Floor)
	}
	same := keptKeyDocAged(t, covHost, day)
	record = &fakeHostKeys{}
	_, _, _ = runCoverage(t, covInput{kept: same, keys: record, applied: &appliedSpec{age: hour, proof: true}})
	if len(record.saved) != 0 {
		t.Errorf("the run asked to keep %v for a document that it already held, want none", record.saved)
	}
}

func TestOwnerHostKeysRecordsADocumentOnlyInAHostsRecord(t *testing.T) {
	owner := t.TempDir()
	older := keptKeyDocAged(t, covHost, 2*day)
	sshdKey, _ := archivetest.Key(t, 3)
	record := hosts.Host{Key: sshdKey, ReportKey: reportKeyLine(t), Pin: hosts.PinFingerprint, KeyDoc: older, EnrolledAt: 1}
	if err := hosts.Save(owner, hosts.Hosts{covHost: record}); err != nil {
		t.Fatal(err)
	}
	h, err := NewOwnerHostKeys(localstate.Paths{Owner: owner}, &keys.State{})
	if err != nil {
		t.Fatal(err)
	}
	if got := h.Kept(covHost); got == nil || got.Floor != older.Floor || h.Kept("s2") != nil {
		t.Fatalf("kept %v for %s and %v for s2, want the record's document and none", got, covHost, h.Kept("s2"))
	}
	newer := keptKeyDocAged(t, covHost, time.Hour)
	if err := h.Keep(map[string]*hosts.KeptKeyDoc{covHost: newer, "s2": keptKeyDocAged(t, "s2", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	stored, err := hosts.Load(owner)
	if err != nil {
		t.Fatal(err)
	}
	if got := stored[covHost].KeyDoc; got == nil || got.Floor != newer.Floor {
		t.Errorf("hosts.json holds %+v for %s, want the newer document", got, covHost)
	}
	if _, held := stored["s2"]; held || len(stored) != 1 {
		t.Errorf("hosts.json holds %d records, want only %s", len(stored), covHost)
	}
}
