package state

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
)

// delegateKeysName holds the host's delegate keys as the TPM's wrapped blobs. Only a blob loads a key, so removing the file
// destroys the keys.
const delegateKeysName = "delegate-keys.json"

// DelegateKeys is the host's delegate key set, and false when it holds none. A file that does not decode is [ErrDamaged]
// and never read as empty, since the next enrol would then make a second key beside one that a delegation may name.
func (s *Store) DelegateKeys(ctx context.Context) (delegatekey.Set, bool, error) {
	return read(ctx, s, delegateKeysName, delegatekey.Decode)
}

func (s *Store) SetDelegateKeys(ctx context.Context, set delegatekey.Set) error {
	b, err := delegatekey.Encode(set)
	return s.put(ctx, delegateKeysName, b, err)
}

func (s *Store) DropDelegateKeys(ctx context.Context) error { return s.remove(ctx, delegateKeysName) }
