package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	packTenant = tenantA
	packScope  = "server:s2"
	packTS     = 1_700_000_000
)

func packEntry(i int) Target { return Target{CA: testKey(5), ID: fmt.Sprintf("id-%05d", i)} }

func packEntries(n int) []Target {
	es := make([]Target, n)
	for i := range es {
		es[i] = packEntry(i)
	}
	return es
}

func packRecordBytes(t testing.TB, es []Target) []byte {
	t.Helper()
	return revocationBytes(t, Revocation{Tenant: packTenant, Role: "narrowing", Scope: packScope, TS: packTS, Add: NewList(es...)})
}

func packExactFit(t *testing.T, limit int) []Target {
	var es []Target
	for len(packRecordBytes(t, append(slices.Clone(es), packEntry(len(es))))) <= limit {
		es = append(es, packEntry(len(es)))
	}
	if len(es) == 0 {
		t.Fatal("not even 1 entry fits the cap")
	}
	es[len(es)-1].ID += strings.Repeat("x", limit-len(packRecordBytes(t, es)))
	return append(es, packEntry(len(es)))
}

func TestPackNarrowingFillsRecordsInRequestOrder(t *testing.T) {
	limit := limitsFor(KindRevokeNarrowing).MaxBytes
	for _, row := range []struct {
		name    string
		entries []Target
		records int
		last    int
		exact   bool
	}{
		{"a list that fits 1 record", packEntries(3), 1, 3, false},
		{"a list that passes the byte cap long before 1,000 entries", packEntries(1500), 3, 0, false},
		{"a record that ends at the byte cap exactly", packExactFit(t, limit), 2, 1, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := PackNarrowing(packTenant, packScope, packTS, row.entries)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != row.records {
				t.Fatalf("%d records, want %d", len(got), row.records)
			}
			var flat []Target
			for i, r := range got {
				for _, e := range r.Add.All() {
					flat = append(flat, e)
				}
				size := len(packRecordBytes(t, flat[len(flat)-r.Add.Len():]))
				if size > limit {
					t.Errorf("record %d is %d bytes, over the %d cap", i, size, limit)
				}
				if err := parseRevocation(t, KindRevokeNarrowing, r); err != nil {
					t.Errorf("record %d: %v", i, err)
				}
				if i+1 < len(got) {
					next, err := canon.Encode(&row.entries[len(flat)])
					if err != nil {
						t.Fatal(err)
					}
					if size+1+len(next) <= limit {
						t.Errorf("record %d stops at %d bytes, though the next entry fits in %d more", i, size, 1+len(next))
					}
				}
			}
			if !slices.Equal(flat, row.entries) {
				t.Error("the entries of the records are not the request's, in its order")
			}
			if row.last != 0 && got[len(got)-1].Add.Len() != row.last {
				t.Errorf("last record has %d entries, want %d", got[len(got)-1].Add.Len(), row.last)
			}
			if size := len(packRecordBytes(t, flat[:got[0].Add.Len()])); row.exact && size != limit {
				t.Errorf("the first record is %d bytes, so the row does not sit on the cap %d", size, limit)
			}

			again, err := PackNarrowing(packTenant, packScope, packTS, row.entries)
			if err != nil || len(again) != len(got) {
				t.Fatalf("second call: %d records, %v", len(again), err)
			}
			for i := range got {
				if !bytes.Equal(revocationBytes(t, got[i]), revocationBytes(t, again[i])) {
					t.Errorf("record %d differs between 2 calls", i)
				}
			}
		})
	}
}

func TestPackNarrowingRefuses(t *testing.T) {
	for _, row := range []struct {
		name    string
		tenant  string
		entries []Target
		want    error
		text    string
	}{
		{"an empty list", packTenant, nil, ErrInvalid, "no entries"},
		{"an entry too big for a record on its own", packTenant,
			[]Target{{CA: testKey(5), Principal: "a@b", Command: strings.Repeat("a", 70_000)}}, ErrLimit, "entry 0"},
		{"an entry that is no legal entry", packTenant, []Target{packEntry(0), {}}, ErrInvalid, "entry 1"},
		{"an entry that holds of, which no writer writes", packTenant,
			[]Target{packEntry(0), {CA: testKey(5), ID: "id-1", Of: validRef}}, ErrInvalid, "add[1]"},
		{"a tenant that is a host name", "a1.example.test", packEntries(1), ErrName, "tenant"},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := PackNarrowing(row.tenant, packScope, packTS, row.entries)
			if !errors.Is(err, row.want) || !strings.Contains(fmt.Sprint(err), row.text) {
				t.Fatalf("got %v, want %v mentioning %q", err, row.want, row.text)
			}
			if got != nil {
				t.Errorf("a refusal returned %d records", len(got))
			}
		})
	}
}
