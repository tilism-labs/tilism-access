package auditlog

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func swap(t *testing.T, old, new string) []byte {
	t.Helper()
	if strings.Count(example1, old) != 1 {
		t.Fatalf("the first example row does not hold %q exactly once", old)
	}
	return []byte(strings.Replace(example1, old, new, 1))
}

func overCap(t *testing.T) []byte {
	t.Helper()
	pad, err := bundle.NewEntries(bundle.Entry[string]{Name: "pad", Value: strings.Repeat("a", MaxRow-100)})
	if err != nil {
		t.Fatal(err)
	}
	row := Row{Actor: "a", Clear: pad, ID: "0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b", Kind: "x", PrevHash: GenesisHash, Seq: 1, Tenant: tenantA}
	raw, err := canon.Encode(&row)
	if err != nil || len(raw) <= MaxRow {
		t.Fatalf("built %d bytes, %v; want more than %d", len(raw), err, MaxRow)
	}
	return raw
}

func TestParseRowRefusesARowThatIsNotACanonicalRowWithinItsLimits(t *testing.T) {
	for _, row := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"a space after a colon", swap(t, `"actor":"agent-m"`, `"actor": "agent-m"`), ErrNotCanonical},
		{"a row over 131,072 bytes", overCap(t), ErrLimit},
		{"an actor of 0 bytes", swap(t, `"actor":"agent-m"`, `"actor":""`), ErrLimit},
		{"an actor of 257 bytes", swap(t, `"actor":"agent-m"`, `"actor":"`+strings.Repeat("a", 257)+`"`), ErrLimit},
		{"a detail without its padding", swap(t, `dHh8="`, `dHh8"`), ErrLimit},
		{"a detail of 98,308 bytes", swap(t, `"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="`, `"`+strings.Repeat("AAAA", 24_577)+`"`), ErrLimit},
		{"an id in upper case", swap(t, `"id":"0b6f`, `"id":"0B6F`), ErrLimit},
		{"a kind with an upper-case letter", swap(t, `"kind":"cert.issued"`, `"kind":"Cert.issued"`), ErrLimit},
		{"a kind of 65 bytes", swap(t, `"kind":"cert.issued"`, `"kind":"`+strings.Repeat("a", 65)+`"`), ErrLimit},
		{"a prev_hash of 63 digits", swap(t, `"prev_hash":"`+GenesisHash, `"prev_hash":"`+GenesisHash[1:]), ErrLimit},
		{"a seq of 0", swap(t, `"seq":1,`, `"seq":0,`), ErrLimit},
		{"a tenant in upper case", swap(t, `0000000000a"`, `0000000000A"`), ErrLimit},
		{"a cert.issued clear with another member in place of serial", swap(t, `"serial":"42"`, `"serials":"42"`), ErrClear},
		{"a cert.issued clear with an 8th member", swap(t, `"serial":"42"`, `"serial":"42","serials":"42"`), ErrClear},
		{"a cert.issued clear with serial twice", swap(t, `"serial":"42"`, `"serial":"42","serial":"42"`), ErrNotCanonical},
		{"a ca of 49 bytes", swap(t, `BN3M"`, `BN3"`), ErrLimit},
		{"a cert of 63 digits", swap(t, `"cert":"5e`, `"cert":"5`), ErrLimit},
		{"a cert_fp of 49 bytes", swap(t, `AAAAAAAAAAAAA","key_id"`, `AAAAAAAAAAAA","key_id"`), ErrLimit},
		{"a key_id of 129 bytes", swap(t, `"key_id":"agent-m"`, `"key_id":"`+strings.Repeat("a", 129)+`"`), ErrLimit},
		{"a serial with a leading zero", swap(t, `"serial":"42"`, `"serial":"042"`), ErrLimit},
		{"a valid_after with a leading zero", swap(t, `"valid_after":"1700000000"`, `"valid_after":"01700000000"`), ErrLimit},
		{"a valid_before with a leading zero", swap(t, `"valid_before":"1700003600"`, `"valid_before":"01700003600"`), ErrLimit},
		{"a valid_before equal to valid_after", swap(t, `"valid_before":"1700003600"`, `"valid_before":"1700000000"`), ErrLimit},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, hash, err := ParseRow(row.raw)
			if !errors.Is(err, row.want) {
				t.Fatalf("ParseRow: %v, want %v", err, row.want)
			}
			if got.Seq != 0 || hash != "" {
				t.Errorf("ParseRow refused and still returned seq %d and hash %q", got.Seq, hash)
			}
		})
	}
}

func TestTheEncodersRefuseWhatTheReadersRefuse(t *testing.T) {
	stray, err := bundle.NewEntries(bundle.Entry[string]{Name: "a", Value: "b"})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name   string
		encode func() error
		want   error
	}{
		{"EncodeRow of a clear on a kind that auditlog.md lists no members for", func() error {
			r := example1Row(t)
			r.Kind, r.Clear = "revoke", stray
			_, err := EncodeRow(r)
			return err
		}, ErrClear},
		{"CheckClear of a clear on a kind that auditlog.md lists no members for", func() error {
			return CheckClear("revoke", map[string]string{"a": "b"})
		}, ErrClear},
		{"EncodeRow of a row at seq 0", func() error {
			r := example1Row(t)
			r.Seq = 0
			_, err := EncodeRow(r)
			return err
		}, ErrLimit},
		{"EncodeCertIssued of a valid_before equal to valid_after", func() error {
			c := example1Issued
			c.ValidBefore = c.ValidAfter
			_, err := EncodeCertIssued(c)
			return err
		}, ErrLimit},
		{"EncodeHead of a head at seq 0", func() error {
			_, err := EncodeHead(Head{Hash: example1Hash, Tenant: tenantA})
			return err
		}, ErrHeadPayload},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := row.encode(); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}
