package state

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/followerstore/anchororder"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const followerName = "follower.json"

// followerLimits hold the largest legal record: a head of [policydoc.MaxDocument] bytes as base64, 16 signatures as base64,
// and 16 key lines in each of the anchor and the signers.
var followerLimits = canon.Limits{MaxBytes: maxFile, MaxDepth: 3, MaxKey: 16, MaxString: 6 << 20,
	MaxEntries: max(bundle.MaxAdminKeys, sshsig.MaxSignatures), MaxValues: 128, MaxHeld: 16 << 20}

type followerFile struct {
	Anchor  followerAnchor `bundle:"anchor"`
	Signed  *followerHead  `bundle:"signed,omitempty"`
	Signers []string       `bundle:"signers,omitempty"`
	Version uint64         `bundle:"version,omitempty"`
}

type followerAnchor struct {
	Hash      string   `bundle:"hash"`
	Keys      []string `bundle:"keys"`
	Threshold uint64   `bundle:"threshold"`
	Version   uint64   `bundle:"version"`
}

type followerHead struct {
	Doc  string   `bundle:"doc"`
	Sigs []string `bundle:"sigs"`
}

var errNoHead = errors.New("the record's head, its version and its signers are not all there or all absent")

// encodeFollower refuses a record that [decodeFollower] would not read back as s: one with a head and no version, or a
// version, signatures or signers and no head.
func encodeFollower(s policydoc.Saved) ([]byte, error) {
	headed := len(s.Signed.Doc) > 0
	if headed != (s.Version != 0) || (!headed && (len(s.Signed.Sigs) > 0 || len(s.Signers) > 0)) {
		return nil, errNoHead
	}
	if s.Anchor.Threshold < 0 {
		return nil, fmt.Errorf("a threshold of %d is not a threshold", s.Anchor.Threshold)
	}
	f := followerFile{Anchor: followerAnchor{Hash: s.Anchor.Hash, Keys: s.Anchor.Keys, Threshold: uint64(s.Anchor.Threshold), Version: s.Anchor.Version}}
	if headed {
		head := followerHead{Doc: base64.StdEncoding.EncodeToString(s.Signed.Doc)}
		for _, sig := range s.Signed.Sigs {
			head.Sigs = append(head.Sigs, base64.StdEncoding.EncodeToString(sig))
		}
		f.Signed, f.Signers, f.Version = &head, s.Signers, s.Version
	}
	return canon.Encode(&f)
}

// decodeFollower checks only the shape and [policydoc.MaxDocument]; [policydoc.NewFollower] verifies the keys and
// signatures when it loads the record.
func decodeFollower(b []byte) (policydoc.Saved, error) {
	var f followerFile
	if _, err := canon.Decode(b, followerLimits, &f); err != nil {
		return policydoc.Saved{}, err
	}
	if f.Anchor.Threshold > bundle.MaxAdminKeys { // keeps the int conversion below from wrapping; CheckAnchor refuses the rest
		return policydoc.Saved{}, fmt.Errorf("anchor threshold %d is above the %d keys that an anchor may hold", f.Anchor.Threshold, bundle.MaxAdminKeys)
	}
	s := policydoc.Saved{Anchor: policydoc.Anchor{Keys: f.Anchor.Keys, Threshold: int(f.Anchor.Threshold), Version: f.Anchor.Version, Hash: f.Anchor.Hash}}
	if f.Signed == nil {
		if f.Version != 0 || len(f.Signers) > 0 {
			return policydoc.Saved{}, errNoHead
		}
		return s, nil
	}
	if f.Version == 0 {
		return policydoc.Saved{}, errNoHead
	}
	doc, err := base64.StdEncoding.Strict().DecodeString(f.Signed.Doc)
	switch {
	case err != nil:
		return policydoc.Saved{}, errors.New("the head is not base64")
	case len(doc) == 0 || len(doc) > policydoc.MaxDocument:
		return policydoc.Saved{}, fmt.Errorf("the head is %d bytes, and a policy document has 1 to %d", len(doc), policydoc.MaxDocument)
	}
	s.Signed.Doc, s.Version, s.Signers = doc, f.Version, f.Signers
	for _, enc := range f.Signed.Sigs {
		sig, err := base64.StdEncoding.Strict().DecodeString(enc)
		if err != nil {
			return policydoc.Saved{}, errors.New("a signature is not base64")
		}
		s.Signed.Sigs = append(s.Signed.Sigs, sig)
	}
	return s, nil
}

type followerStore struct{ s *Store }

var _ policydoc.Store = followerStore{}

// Follower is the record as a [policydoc.Store]. A record that does not decode is [ErrDamaged], never an empty store,
// because a host that read it as none would take any anchor. The caller holds the state lock.
func (s *Store) Follower() policydoc.Store { return followerStore{s} }

func (f followerStore) Load(ctx context.Context) (policydoc.Saved, bool, error) {
	return read(ctx, f.s, followerName, decodeFollower)
}

// Save is the compare-and-save of [policydoc.Store], whose compare is [anchororder.MaySave]. A record that does not pass is
// [policydoc.ErrChain] and a damaged one is [ErrDamaged], and both are left as they were. The state lock makes the compare and
// the write 1 step.
func (f followerStore) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	cur, ok, err := f.Load(ctx)
	if err != nil {
		return err
	}
	if err := anchororder.MaySave(cur, ok, held, next); err != nil {
		return err
	}
	return f.s.putFollower(ctx, next)
}

// WriteAnchor replaces the record with one of a and no head. It refuses ([policydoc.ErrChain]) what [anchororder.MayReplace]
// refuses, and a damaged record is [ErrDamaged] and is never replaced. The caller applies [policydoc.CheckAnchor].
func (s *Store) WriteAnchor(ctx context.Context, a policydoc.Anchor) error {
	cur, ok, err := s.Follower().Load(ctx)
	if err != nil {
		return err
	}
	if ok {
		if err := anchororder.MayReplace(cur, a); err != nil {
			return err
		}
	}
	return s.putFollower(ctx, policydoc.Saved{Anchor: a})
}

func (s *Store) putFollower(ctx context.Context, saved policydoc.Saved) error {
	b, err := encodeFollower(saved)
	return s.put(ctx, followerName, b, err)
}

func (s *Store) DropFollower(ctx context.Context) error { return s.remove(ctx, followerName) }
