package bundle

import (
	"errors"
	"testing"
)

func TestCheckDraftAgreesWithAdmitFromOnTheSignedForm(t *testing.T) {
	const long = 2_000_000_000
	v := testVerifier(t)
	// A room is built by the row that runs and not when the table is, so that a narrowed -run does not pay for the 20,000.
	room := func(role string, n int) func() []heldRev {
		return func() []heldRev { return heldRecords(role, n, 1, 400, long) }
	}
	clearedOne := func() []heldRev {
		full := room("narrowing", 20_000)()
		rev := record("owner")
		rev.Clear = NewList(Ref{stored2ID(t, full[0]), 0})
		return append(full, heldRev{rev, []int{1, 2}})
	}
	fresh := record("narrowing", Target{CA: testKey(5), Serial: 99_999, NotAfter: long})
	elsewhere := fresh
	elsewhere.Scope = "server:s3"
	for _, row := range []struct {
		name    string
		held    func() []heldRev
		rev     Revocation
		signers []int
		want    error
	}{
		{"a narrowing record that passes", nil, fresh, []int{6}, nil},
		{"a narrowing entry under a CA other than the routine CA", nil, record("narrowing", Target{CA: testKey(8), ID: "x"}), []int{6}, ErrScope},
		{"a narrowing serial under an admin CA", nil, record("narrowing", Target{CA: testKey(1), Serial: 1, NotAfter: long}), []int{6}, ErrScope},
		{"a narrowing record for another server", nil, elsewhere, []int{6}, ErrScope},
		{"a narrowing record that takes the key past 20,000", room("narrowing", 20_000), fresh, []int{6}, ErrCap},
		{"a narrowing record that takes the key to exactly 20,000", room("narrowing", 19_999), fresh, []int{6}, nil},
		{"a narrowing record when an owner cleared 1 of the 20,000", clearedOne, fresh, []int{6}, nil},
		{"an agent entry that names no agent", nil, record("agent", Target{CA: testKey(5), ID: "nobody"}), []int{3}, ErrScope},
		{"a delegate ID under another delegation's CA", nil, record("delegated:ci", Target{CA: testKey(11), ID: "x"}), []int{8}, ErrScope},
		{"a delegate record that takes the delegate past 5,000", room("delegated:ci", 5_000), record("delegated:ci", Target{CA: testKey(8), ID: "x"}), []int{8}, ErrCap},
		{"an owner entry under a CA that the document lacks, which is kept and not refused", nil, record("owner", Target{CA: testKey(30), Serial: 1}), []int{1}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := revGrants()
			kind, _ := kindOf(namespaceOf(row.rev.Role))
			draft, raw, err := NewRevocationDraft(kind, row.rev)
			if err != nil {
				t.Fatal(err)
			}
			var held []Stored
			if row.held != nil {
				held = asStored(t, row.held())
			}
			if got := CheckDraft(g, seq(held...), draft, hostNow); !errors.Is(got, row.want) {
				t.Errorf("CheckDraft = %v; want %v", got, row.want)
			}
			out, err := AdmitFrom(g, seq(held...), []Parsed{signedBy(t, v, namespaceOf(row.rev.Role), raw, row.signers...)}, hostNow)
			if err != nil {
				t.Fatalf("AdmitFrom: %v", err)
			}
			if got := out[0].Err; !errors.Is(got, row.want) {
				t.Errorf("AdmitFrom on the signed form = %v; want %v", got, row.want)
			}
		})
	}
}

func TestCheckDraftRefusesAGrantsDraft(t *testing.T) {
	draft, _, err := NewGrantsDraft(baseGrants())
	if err != nil {
		t.Fatal(err)
	}
	if got := CheckDraft(revGrants(), seq(), draft, hostNow); !errors.Is(got, ErrInvalid) {
		t.Errorf("CheckDraft of a grants draft = %v; want ErrInvalid", got)
	}
}
