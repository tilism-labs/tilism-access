package state

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/host/signedjournal"
)

// signedName is the host's journal of the requests that it signed a delegate certificate for. Only the signer writes it
// and a tenant change removes it.
const signedName = "delegate-signed.json"

// Signed is the host's signed-request journal, empty for a host that has signed none. A file that does not decode is
// [ErrDamaged] and never an empty journal, since a journal read as empty would let the host sign again for a request that it
// signed already.
func (s *Store) Signed(ctx context.Context) (signedjournal.Journal, error) {
	j, _, err := read(ctx, s, signedName, signedjournal.Decode)
	return j, err
}

// SetSigned replaces the host's journal with j. The caller holds the lock.
func (s *Store) SetSigned(ctx context.Context, j signedjournal.Journal) error {
	b, err := signedjournal.Encode(j)
	return s.put(ctx, signedName, b, err)
}

func (s *Store) DropSigned(ctx context.Context) error { return s.remove(ctx, signedName) }
