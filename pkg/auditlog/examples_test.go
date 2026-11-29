package auditlog

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestTheSpecExamplesEncodeToTheirBytesAndChainToTheirHashes(t *testing.T) {
	second := Row{
		Actor: "back\\slash \b\f\r\t / \x7f end", Detail: "f4Av", ID: "0d9e3a5c-7b61-4f0a-8c2d-5e1f9a3b7c42", Kind: "revoke",
		PrevHash: strings.Repeat("ab", 32), Seq: 8, Tenant: tenantB, TS: 1794830400987654,
	}
	for _, row := range []struct {
		name string
		row  Row
		raw  string
		hash string
		from Head
	}{
		{"the first row of a tenant, with an issuance", example1Row(t), example1, example1Hash, genesis(tenantA)},
		{"a row of another kind with escapes in its actor", second, example2, example2Hash, Head{Hash: strings.Repeat("ab", 32), Seq: 7, Tenant: tenantB, TS: 1794830400987654}},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw, err := EncodeRow(row.row)
			if err != nil || string(raw) != row.raw {
				t.Fatalf("EncodeRow = %q, %v; want the example's bytes", raw, err)
			}
			got, hash, err := ParseRow(raw)
			if err != nil || hash != row.hash || !reflect.DeepEqual(got, row.row) {
				t.Fatalf("ParseRow = %+v, %s, %v; want the example's fields and hash %s", got, hash, err, row.hash)
			}
			head, rows, err := Chain(row.from, [][]byte{raw})
			if err != nil || head != row.row.Head(row.hash) || len(rows) != 1 {
				t.Fatalf("Chain = %+v, %d rows, %v; want the head of the row", head, len(rows), err)
			}
		})
	}
}

func TestTheSpecExampleHeadIsTheHeadOfTheFirstRow(t *testing.T) {
	payload, err := EncodeHead(example1Row(t).Head(example1Hash))
	if err != nil || string(payload) != exampleHead {
		t.Fatalf("EncodeHead = %q, %v; want the example payload", payload, err)
	}
	if got, err := ParseCertIssued(example1Row(t)); err != nil || got != example1Issued {
		t.Fatalf("ParseCertIssued = %+v, %v; want %+v", got, err, example1Issued)
	}
}

func TestParseCertIssuedRefusesTheClearOfAnotherKind(t *testing.T) {
	r := example1Row(t)
	r.Kind = "cert.issued2"
	if got, err := ParseCertIssued(r); !errors.Is(err, ErrClear) || got != (CertIssued{}) {
		t.Fatalf("ParseCertIssued = %+v, %v; want the zero value and %v", got, err, ErrClear)
	}
}

func TestParseRowAcceptsTheRowThatChargesTheDecoderMost(t *testing.T) {
	row := Row{Actor: "a", ID: "0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b", Kind: "x", PrevHash: GenesisHash, Seq: 1, Tenant: tenantA}
	fixed, err := canon.Encode(&row)
	if err != nil {
		t.Fatal(err)
	}
	room := MaxRow - len(fixed) - len(`,"clear":{}`)
	var pairs []bundle.Entry[string]
	for n := 0; room >= len(shortName(n))+len(`"":"v",`); n++ {
		room -= len(shortName(n)) + len(`"":"v",`)
		pairs = append(pairs, bundle.Entry[string]{Name: shortName(n), Value: "v"})
	}
	if row.Clear, err = bundle.NewEntries(pairs...); err != nil {
		t.Fatal(err)
	}
	raw, err := canon.Encode(&row)
	if err != nil || len(raw) > MaxRow || len(raw) < MaxRow-16 {
		t.Fatalf("built %d bytes, %v; want just under %d", len(raw), err, MaxRow)
	}
	if _, _, err := ParseRow(raw); err != nil {
		t.Fatalf("ParseRow of a row of %d clear members: %v", len(pairs), err)
	}
}

func shortName(n int) string {
	var b []byte
	for n++; n > 0; n = (n - 1) / 26 {
		b = append(b, byte('a'+(n-1)%26))
	}
	slices.Reverse(b)
	return string(b)
}
