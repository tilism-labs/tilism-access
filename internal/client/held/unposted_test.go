package held

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func unpostedPath(state, name string) string {
	return filepath.Join(state, dirName, unpostedName, name)
}

func putPosted(t *testing.T, state string, e *commonv1.Entry) {
	t.Helper()
	put(t, recordPath(state, recordName(bundle.RecordID(e.GetObject()))), envelopeOf(t, wire.KindRevocation, e))
}

func ids(recs []Record) (out []string) {
	for _, r := range recs {
		out = append(out, r.ID)
	}
	return out
}

func TestKeepNeverPrunesAnUnpostedRecordAndLoadGivesItFirst(t *testing.T) {
	t.Run("a keep into a full store removes the oldest posted records", func(t *testing.T) {
		state := t.TempDir()
		for ts := uint64(100); ts < 100+maxRecords; ts++ {
			putPosted(t, state, recordEntry(t, tenant, "tenant", ts))
		}
		for ts := uint64(1); ts <= 2; ts++ {
			if err := KeepRecord(state, recordEntry(t, tenant, "tenant", ts)); err != nil {
				t.Fatal(err)
			}
		}
		un, skipped, err := Unposted(state, tenant)
		if err != nil || len(skipped) != 0 || len(un) != 2 {
			t.Fatalf("Unposted = %d records, %v, %v, want the 2 that were kept", len(un), skipped, err)
		}
		for _, server := range []string{"web1", "db1"} {
			c, _ := mustLoad(t, state, server)
			if got := tsOf(c); len(got) != maxRecords || got[0] != 1 || got[1] != 2 || got[2] != 102 || got[maxRecords-1] != 100+maxRecords-1 {
				t.Errorf("%s: Load has %d records, from ts %v, want 256 with 1, 2 first and the posted ones from 102", server, len(got), got[:3])
			}
		}
	})
	t.Run("Load puts an unposted record before the posted ones whatever its ts", func(t *testing.T) {
		state := t.TempDir()
		putPosted(t, state, recordEntry(t, tenant, "tenant", 10))
		putPosted(t, state, recordEntry(t, tenant, "tenant", 20))
		if err := KeepRecord(state, recordEntry(t, tenant, "tenant", 15)); err != nil {
			t.Fatal(err)
		}
		if c, _ := mustLoad(t, state, "web1"); !slices.Equal(tsOf(c), []uint64{15, 10, 20}) {
			t.Errorf("Load has the records at ts %v, want 15, 10, 20", tsOf(c))
		}
	})
	t.Run("a store past its bound that was never pruned sends every unposted record", func(t *testing.T) {
		state := t.TempDir()
		for ts := uint64(100); ts < 100+maxRecords; ts++ {
			putPosted(t, state, recordEntry(t, tenant, "tenant", ts))
		}
		e := recordEntry(t, tenant, "tenant", 5)
		put(t, unpostedPath(state, recordName(bundle.RecordID(e.GetObject()))), envelopeOf(t, wire.KindRevocation, e))
		c, _ := mustLoad(t, state, "web1")
		if got := tsOf(c); len(got) != maxRecords || got[0] != 5 || got[1] != 101 {
			t.Errorf("Load has %d records, from ts %v, want 256 with the unposted 5 first and posted 100 left out", len(got), got[:2])
		}
	})
	t.Run("a record held in both directories loads once, as the unposted one", func(t *testing.T) {
		state := t.TempDir()
		e := recordEntry(t, tenant, "tenant", 7)
		putPosted(t, state, e)
		if err := KeepRecord(state, e); err != nil {
			t.Fatal(err)
		}
		if c, _ := mustLoad(t, state, "web1"); len(c.Records) != 1 {
			t.Errorf("Load has %d records, want the 1", len(c.Records))
		}
	})
}

func TestSettleMovesOnlyTheRecordItIsGivenOutOfTheUnpostedOnes(t *testing.T) {
	state := t.TempDir()
	a, b := recordEntry(t, tenant, "tenant", 1), recordEntry(t, tenant, "tenant", 2)
	for _, e := range []*commonv1.Entry{a, b} {
		if err := KeepRecord(state, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := Settle(state, bundle.RecordID(a.GetObject())); err != nil {
		t.Fatalf("Settle: %v", err)
	}
	un, _, err := Unposted(state, tenant)
	if err != nil || !slices.Equal(ids(un), []string{bundle.RecordID(b.GetObject())}) {
		t.Errorf("Unposted = %v (%v), want only the record that was not settled", ids(un), err)
	}
	if _, err := os.Lstat(recordPath(state, recordName(bundle.RecordID(a.GetObject())))); err != nil {
		t.Errorf("the settled record is not in records: %v", err)
	}
	if c, _ := mustLoad(t, state, "web1"); len(c.Records) != 2 {
		t.Errorf("Load has %d records, want both: a settled record is still sent by a push", len(c.Records))
	}
	if err := Settle(state, bundle.RecordID(a.GetObject())); err != nil {
		t.Errorf("settling a record that is no longer unposted: %v", err)
	}
	for _, id := range []string{"", "../x", "sha256:" + string(bytes.Repeat([]byte("A"), 64))} {
		if err := Settle(state, id); err == nil {
			t.Errorf("Settle(%q) answered no error", id)
		}
	}
}

func plantSigned(t *testing.T, state string, sigs func(*commonv1.Entry) [][]byte) string {
	t.Helper()
	e := recordEntry(t, tenant, "tenant", 7)
	e.Sigs = sigs(e)
	p := unpostedPath(state, recordName(bundle.RecordID(e.GetObject())))
	put(t, p, envelopeOf(t, wire.KindRevocation, e))
	return p
}

func TestUnpostedSkipsWhatIsNotThisTenantsOwn(t *testing.T) {
	tests := []struct {
		name string
		put  func(t *testing.T, state string) string
	}{
		{"a record of another tenant", func(t *testing.T, state string) string {
			e := recordEntry(t, otherTenant, "tenant", 7)
			p := unpostedPath(state, recordName(bundle.RecordID(e.GetObject())))
			put(t, p, envelopeOf(t, wire.KindRevocation, e))
			return p
		}},
		{"a record under a name that is not its ID", func(t *testing.T, state string) string {
			p := unpostedPath(state, recordName(bundle.RecordID([]byte("another record"))))
			put(t, p, envelopeOf(t, wire.KindRevocation, recordEntry(t, tenant, "tenant", 7)))
			return p
		}},
		{"a file over the cap of a record", func(t *testing.T, state string) string {
			p := unpostedPath(state, recordName(bundle.RecordID([]byte("a big one"))))
			put(t, p, bytes.Repeat([]byte("x"), wire.RecordCap+1))
			return p
		}},
		// The next 5 are each a record that fails the whole PostRecords call, so that 1 of them left in the store would
		// hold back every record after it.
		{"a record for a server, which no revoke of this device signs and the service may have no head for", func(t *testing.T, state string) string {
			e := recordEntry(t, tenant, "server:nosuch", 7)
			p := unpostedPath(state, recordName(bundle.RecordID(e.GetObject())))
			put(t, p, envelopeOf(t, wire.KindRevocation, e))
			return p
		}},
		{"a record signed in a namespace that PostRecords does not take", func(t *testing.T, state string) string {
			return plantSigned(t, state, func(e *commonv1.Entry) [][]byte {
				return [][]byte{armoredSig(t, bundle.NamespaceGrants, e.GetObject())}
			})
		}},
		{"a record signed in 2 namespaces", func(t *testing.T, state string) string {
			return plantSigned(t, state, func(e *commonv1.Entry) [][]byte {
				return [][]byte{e.GetSigs()[0], armoredSig(t, bundle.NamespaceRevokeAgent, e.GetObject())}
			})
		}},
		{"a record whose signature does not read", func(t *testing.T, state string) string {
			return plantSigned(t, state, func(*commonv1.Entry) [][]byte { return [][]byte{[]byte("not an armored signature")} })
		}},
		{"a record with a signature over the limit of the entry check", func(t *testing.T, state string) string {
			blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
			for _, field := range [][]byte{bytes.Repeat([]byte("k"), commonv1.MaxSigBytes), []byte(bundle.NamespaceRevokeOwner), nil, []byte("sha512"), []byte("s")} {
				blob = append(blob, sshsigtest.LenPrefixed(field)...)
			}
			return plantSigned(t, state, func(*commonv1.Entry) [][]byte { return [][]byte{sshsigtest.Armor(blob)} })
		}},
		{"a link to a record", func(t *testing.T, state string) string {
			e := recordEntry(t, tenant, "tenant", 7)
			target := filepath.Join(t.TempDir(), "elsewhere.json")
			put(t, target, envelopeOf(t, wire.KindRevocation, e))
			p := unpostedPath(state, recordName(bundle.RecordID(e.GetObject())))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			return p
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			good := recordEntry(t, tenant, "tenant", 1)
			if err := KeepRecord(state, good); err != nil {
				t.Fatal(err)
			}
			bad := tc.put(t, state)
			un, skipped, err := Unposted(state, tenant)
			if err != nil || !slices.Equal(ids(un), []string{bundle.RecordID(good.GetObject())}) || len(skipped) != 1 || skipped[0].File != bad {
				t.Errorf("Unposted = %v, skipped %+v (%v), want only the good record, and %s named", ids(un), skipped, err, bad)
			}
			c, skipped := mustLoad(t, state, "web1")
			if len(c.Records) != 1 || len(skipped) != 1 || skipped[0].File != bad {
				t.Errorf("Load has %d records, skipped %+v, want the good record and %s named", len(c.Records), skipped, bad)
			}
		})
	}
	if _, _, err := Unposted(t.TempDir(), ""); err == nil {
		t.Error("Unposted answered for a tenant that is no ID")
	}
}

func TestUnpostedListsNoMoreFilesThanItsBound(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Dir(unpostedPath(state, "x"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range maxUnpostedFiles + 1 {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, skipped, err := Unposted(state, tenant)
	if err != nil {
		t.Fatal(err)
	}
	more := 0
	for _, s := range skipped {
		if s.File == dir {
			more++
		}
	}
	if more != 1 || len(skipped) != maxUnpostedFiles+1 {
		t.Errorf("Unposted skipped %d files and named the directory %d times, want %d files and the directory once", len(skipped), more, maxUnpostedFiles)
	}
}

func TestAnUnpostedDirectoryThatIsAFileIsAnErrorAndNotAnEmptyStore(t *testing.T) {
	state := t.TempDir()
	put(t, filepath.Join(state, dirName, unpostedName), []byte("not a directory"))
	if _, _, err := Unposted(state, tenant); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("Unposted = %v, want a refusal", err)
	}
	if err := KeepRecord(state, recordEntry(t, tenant, "tenant", 1)); err == nil {
		t.Error("KeepRecord kept a record into a directory that is a file")
	}
}
