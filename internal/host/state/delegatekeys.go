package state

import (
	"context"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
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

// NamedDelegateKeys is the public keys of held that a delegation of the applied, confirmed or staged document names. A
// document that cannot be read is an error and never an empty answer, so a caller never takes a key to be unnamed because
// it could not look.
func (s *Store) NamedDelegateKeys(ctx context.Context, held delegatekey.Set) ([]string, error) {
	var docs []bundle.Grants
	doc, ok, err := s.Applied(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		g, err := grantsOf(doc, appliedName)
		if err != nil {
			return nil, err
		}
		docs = append(docs, g)
	}
	staged, ok, err := s.Staged(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		g, err := grantsOf(staged.Doc, applyingName)
		if err != nil {
			return nil, err
		}
		docs = append(docs, g)
	}
	hash, ok, err := s.ConfirmedHash(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		g, err := s.Confirmed(ctx, hash)
		if err != nil {
			return nil, err
		}
		docs = append(docs, g)
	}
	return delegatekey.NamedOf(held.Pubs(), docs...)
}

// grantsOf returns an error and never an empty document for a document of another kind, because the keys it names would
// read as unnamed and [delegatekey.Keep] would destroy them for good.
func grantsOf(doc bundle.Parsed, file string) (bundle.Grants, error) {
	g, ok := doc.Grants()
	if !ok {
		return bundle.Grants{}, damaged(file, fmt.Errorf("the document is a %s, not a grants document", doc.Kind()))
	}
	return g, nil
}

// PruneDelegateKeys destroys the delegate keys that no document names and that do not wait ([delegatekey.Keep]), and
// returns their SHA256 fingerprints. A failed write still returns the fingerprints, since the keys may be gone after the
// rename, and an error with none destroyed nothing. The caller holds the lock and calls it once a run has finished or
// reverted its change.
func (s *Store) PruneDelegateKeys(ctx context.Context) ([]string, error) {
	held, ok, err := s.DelegateKeys(ctx)
	if err != nil || !ok || len(held.Keys) == 0 {
		return nil, err
	}
	named, err := s.NamedDelegateKeys(ctx, held)
	if err != nil {
		return nil, err
	}
	kept := delegatekey.Keep(held, named)
	if len(kept.Keys) == len(held.Keys) {
		return nil, nil
	}
	var gone []string
	for _, k := range held.Keys {
		if !slices.Contains(kept.Pubs(), k.Pub) {
			gone = append(gone, delegatekey.Fingerprint(k.Pub))
		}
	}
	return gone, s.SetDelegateKeys(ctx, kept)
}
