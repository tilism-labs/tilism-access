package auditlog

import (
	"errors"
	"testing"
)

func TestChainRefusesARunThatBreaksSteps2To4OrItsTenant(t *testing.T) {
	next := func(change func(*Row)) []byte {
		r := Row{
			Actor: "owner", ID: "0d9e3a5c-7b61-4f0a-8c2d-5e1f9a3b7c42", Kind: "policy.published", PrevHash: example1Hash, Seq: 2,
			Tenant: tenantA, TS: 1700000000123456,
		}
		change(&r)
		raw, err := EncodeRow(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, row := range []struct {
		name   string
		second []byte
		want   error
	}{
		{"a second row that follows the first", next(func(*Row) {}), nil},
		{"a second row at seq 3", next(func(r *Row) { r.Seq = 3 }), ErrSeq},
		{"a second row whose prev_hash is 1 digit off", next(func(r *Row) { r.PrevHash = "0" + example1Hash[1:] }), ErrPrevHash},
		{"a second row 1 microsecond before the first", next(func(r *Row) { r.TS-- }), ErrTS},
		{"a second row of another tenant", next(func(r *Row) { r.Tenant = tenantB }), ErrTenant},
	} {
		t.Run(row.name, func(t *testing.T) {
			head, rows, err := Chain(genesis(tenantA), [][]byte{[]byte(example1), row.second})
			if !errors.Is(err, row.want) {
				t.Fatalf("Chain: %v, want %v", err, row.want)
			}
			if row.want == nil && (head.Seq != 2 || head.Hash != HashRow(row.second) || len(rows) != 2) {
				t.Errorf("Chain = %+v with %d rows; want the head of the second row", head, len(rows))
			}
			if row.want != nil && (head != Head{} || rows != nil) {
				t.Errorf("Chain refused and still returned %+v with %d rows", head, len(rows))
			}
		})
	}
}
