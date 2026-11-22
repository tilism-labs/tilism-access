package verify

import (
	"errors"
	"fmt"
	"iter"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Readmissible reports whether a refusal for reason is one that a later document can change, as one with
// [bundle.ErrScope] or [bundle.ErrQuorum] is. A refusal with [bundle.ErrCap] is final, since a role's key holder could
// otherwise fill the store with records that every document has the host judge.
func Readmissible(reason error) bool {
	return errors.Is(reason, bundle.ErrScope) || errors.Is(reason, bundle.ErrQuorum)
}

type Refusal struct {
	ID   string
	Kept Kept
}

type Candidate struct {
	ID, Basis string
}

// Candidates are the records of refused whose basis under g ([bundle.Bases]) differs from the basis that they were
// refused under, in the order of refused. It holds 1 record at a time, and leaves out owner records and records whose
// bytes do not read as a record.
func Candidates(g bundle.Grants, refused iter.Seq2[Refusal, error]) iter.Seq2[Candidate, error] {
	return func(yield func(Candidate, error) bool) {
		bases := bundle.NewBases(g)
		for ref, err := range refused {
			if err != nil {
				yield(Candidate{}, fmt.Errorf("verify: refused records: %w", err))
				return
			}
			if ref.Kept.Namespace == bundle.NamespaceRevokeOwner {
				continue
			}
			fp, err := bundle.ReadFootprint(ref.Kept.Namespace, ref.Kept.Raw)
			if err != nil {
				continue
			}
			if b := bases.Of(fp); b != ref.Kept.Scope && !yield(Candidate{ref.ID, b}, nil) {
				return
			}
		}
	}
}
