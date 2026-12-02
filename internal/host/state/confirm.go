package state

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// KeepConfirmed atomically copies applied.json to confirmed.json, and does nothing and fails when applied.json is another
// document than hash. Call it before [revert.Guard.Arm], so a crash between the 2 never leaves a record with nothing to
// revert to, and skip it while a change already waits. A host with no applied.json gets [verify.ErrNoApplied].
func (s *Store) KeepConfirmed(ctx context.Context, hash string) error {
	b, ok, err := s.load(ctx, appliedName)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("state: %w", verify.ErrNoApplied)
	}
	cur, err := verify.DecodeApplied(ctx, s.verifier, b)
	switch {
	case err != nil:
		return damaged(appliedName, err)
	case cur.Head.Hash != hash:
		return fmt.Errorf("state: applied.json is the document %s and not %s, so a change already waits", cur.Head.Hash, hash)
	}
	return s.put(ctx, ConfirmedName, b, nil)
}

// DropConfirmed removes confirmed.json durably, and is the same when it is not there. Call it only after the unconfirmed
// record is gone, since a record whose confirmed document is gone cannot revert.
func (s *Store) DropConfirmed(ctx context.Context) error { return s.remove(ctx, ConfirmedName) }

// ConfirmedHash is the hash of the document that confirmed.json holds, verified as applied.json is, and false when there
// is no confirmed.json.
func (s *Store) ConfirmedHash(ctx context.Context) (string, bool, error) {
	cur, ok, err := read(ctx, s, ConfirmedName, func(b []byte) (bundle.Current, error) { return verify.DecodeApplied(ctx, s.verifier, b) })
	if err != nil || !ok {
		return "", false, err
	}
	return cur.Head.Hash, true, nil
}

// Stage writes applying.json for a, the document that the run is about to arm and publish. The caller holds the lock, and
// removes it with [Store.Unstage] once a is recorded as applied or known never to have gone live.
func (s *Store) Stage(ctx context.Context, a verify.Applying) error {
	if err := generation.ValidName(a.Generation); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	b, err := verify.EncodeApplying(a)
	return s.put(ctx, applyingName, b, err)
}

// Staged is the document that applying.json holds, and false when there is none. A file that fails
// [verify.DecodeApplying], or that names no generation that Install would take, is damage.
func (s *Store) Staged(ctx context.Context) (verify.Applying, bool, error) {
	return read(ctx, s, applyingName, func(b []byte) (verify.Applying, error) {
		a, err := verify.DecodeApplying(ctx, s.verifier, b)
		if err == nil {
			err = generation.ValidName(a.Generation)
		}
		return a, err
	})
}

// AppliedOrStaged is whether the host has applied a grants document or has one staged, so that the host counts as
// having applied from the moment it stages its first. Damage in either file is its error.
func (s *Store) AppliedOrStaged(ctx context.Context) (bool, error) {
	_, applied, err := s.Applied(ctx)
	if err != nil || applied {
		return applied, err
	}
	_, staged, err := s.Staged(ctx)
	return staged, err
}

func (s *Store) Unstage(ctx context.Context) error { return s.remove(ctx, applyingName) }

// confirmed is the bytes and grants of confirmed.json, which hash must name, verified as applied.json is. A missing file
// is damage here, unlike applied.json, because an unconfirmed record says the document is kept.
func (s *Store) confirmed(ctx context.Context, hash string) ([]byte, bundle.Grants, error) {
	b, ok, err := s.load(ctx, ConfirmedName)
	switch {
	case err != nil:
		return nil, bundle.Grants{}, err
	case !ok:
		return nil, bundle.Grants{}, damaged(ConfirmedName, errors.New("the file is gone"))
	}
	cur, err := verify.DecodeApplied(ctx, s.verifier, b)
	switch {
	case err != nil:
		return nil, bundle.Grants{}, damaged(ConfirmedName, err)
	case cur.Head.Hash != hash:
		return nil, bundle.Grants{}, damaged(ConfirmedName, errors.New("the file holds another document than the one that was asked for"))
	}
	g, _ := cur.Doc.Grants()
	return b, g, nil
}

// Confirmed is the grants document of confirmed.json, which hash must name. It is [ErrDamaged] when the file is gone,
// cannot be believed, or holds another document than hash.
func (s *Store) Confirmed(ctx context.Context, hash string) (bundle.Grants, error) {
	_, g, err := s.confirmed(ctx, hash)
	return g, err
}

// Land makes the confirmed document that hash names the applied one again after a revert, and the floor never lowers.
// reverted are added to replaced.json before applied.json is written, so the chain check refuses each when sync sends it
// again. confirmed.json stays until [Store.DropConfirmed], so a crash has the next run land the same document again.
func (s *Store) Land(ctx context.Context, hash string, reverted []string) error {
	if len(reverted) == 0 {
		return errors.New("state: a revert undid no document, which would leave the rollback guard without it")
	}
	for _, h := range reverted {
		if !names.ValidPreviousHash(h) {
			return fmt.Errorf("state: the reverted document is not named by a document hash: %s", canon.Quote([]byte(h)))
		}
	}
	b, g, err := s.confirmed(ctx, hash)
	if err != nil {
		return err
	}
	return s.install(ctx, b, g, reverted, false)
}
