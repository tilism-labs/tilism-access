package bundle

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func baseSyncProof() SyncProof {
	return SyncProof{
		Aud:      "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:" + strings.Repeat("ab", 32),
		HeadHash: "sha256:" + strings.Repeat("0", 64), HeadVersion: 2, Host: "s2", Nonce: strings.Repeat("0123456789abcdef", 4),
		Records: "sha256:" + strings.Repeat("ab", 32), TS: 1_700_000_000,
	}
}

func syncProofBytes(t testing.TB, p SyncProof) []byte {
	t.Helper()
	raw, err := canon.Encode(&p)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func largestSyncProof() SyncProof {
	p := baseSyncProof()
	p.Aud = strings.Repeat("a", 224)
	p.Host = strings.Repeat("a", 31) + "." + strings.Repeat("a", 29) + ".aa"
	p.HeadVersion, p.TS = canon.MaxSafeInt, canon.MaxSafeInt
	return p
}

func TestNewSyncProofDraftReturnsTheBytesParseDraftReads(t *testing.T) {
	over := baseSyncProof()
	over.Aud = strings.Repeat("a", 225)
	for _, row := range []struct {
		name string
		in   SyncProof
		want error
	}{
		{"the largest proof", largestSyncProof(), nil},
		{"a proof with an audience of 225 bytes", over, ErrLimit},
	} {
		t.Run(row.name, func(t *testing.T) {
			d, raw, err := NewSyncProofDraft(row.in)
			if !errors.Is(err, row.want) {
				t.Fatalf("NewSyncProofDraft = %v; want %v", err, row.want)
			}
			if err != nil {
				return
			}
			again, err := ParseDraft(KindSync, raw)
			if err != nil || d.DraftKind() != KindSync || !reflect.DeepEqual(*again.syncProof, row.in) {
				t.Errorf("ParseDraft of the bytes = %+v, %v; want the proof it was built from, of kind sync", again.syncProof, err)
			}
		})
	}
}

func TestParseRefusesASyncProofOf1025Bytes(t *testing.T) {
	raw := syncProofBytes(t, baseSyncProof())
	raw = append(raw, strings.Repeat(" ", 1025-len(raw))...)
	if _, err := ParseDraft(KindSync, raw); !errors.Is(err, ErrLimit) {
		t.Errorf("ParseDraft of %d bytes = %v; want %v", len(raw), err, ErrLimit)
	}
}
