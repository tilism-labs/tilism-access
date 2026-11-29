package auditlog

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// Chain checks rows, a run in ascending seq of from's tenant, and returns the head of the run's last row with the rows
// read. from is the head of the row before the run, or for a tenant's first row a Head of [GenesisHash], the tenant,
// and a seq and ts of 0. A refusal names the row by its place in the run and returns no head and no rows.
func Chain(from Head, rows [][]byte) (Head, []Row, error) {
	at := from
	read := make([]Row, 0, len(rows))
	for i, raw := range rows {
		r, hash, err := ParseRow(raw)
		if err == nil {
			err = follows(at, r)
		}
		if err != nil {
			return Head{}, nil, fmt.Errorf("auditlog: row %d of the run: %w", i, err)
		}
		read = append(read, r)
		at = r.Head(hash)
	}
	return at, read, nil
}

func follows(prev Head, r Row) error {
	switch {
	case r.Tenant != prev.Tenant:
		return fmt.Errorf("%w: the row is of tenant %s, and the chain of %s", ErrTenant, r.Tenant, canon.Quote([]byte(prev.Tenant)))
	case r.Seq != prev.Seq+1:
		return fmt.Errorf("%w: seq %d after %d", ErrSeq, r.Seq, prev.Seq)
	case r.PrevHash != prev.Hash:
		return fmt.Errorf("%w: at seq %d", ErrPrevHash, r.Seq)
	case r.TS < prev.TS:
		return fmt.Errorf("%w: ts %d after %d, at seq %d", ErrTS, r.TS, prev.TS, r.Seq)
	}
	return nil
}
