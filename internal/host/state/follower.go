package state

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	if !headed {
		return canon.Encode(&f)
	}
	head := followerHead{Doc: docMark}
	for _, sig := range s.Signed.Sigs {
		head.Sigs = append(head.Sigs, base64.StdEncoding.EncodeToString(sig))
	}
	f.Signed, f.Signers, f.Version = &head, s.Signers, s.Version
	out, err := canon.Encode(&f)
	if err != nil {
		return nil, err
	}
	return spliceDoc(out, s.Signed.Doc), nil
}

// docMark stands for the head's bytes while the rest of the record is encoded, and is then spliced out for their base64.
// Encoding the head of up to 4 MiB through canon would hold 2 to 3 copies of it.
const docMark = "="

// spliceDoc replaces [docMark] in out with the base64 of doc. The mark's field, `"doc":"=","sigs"`, is in the record once,
// since key lines and signatures are base64 or quoted key lines, and base64 never needs an escape.
func spliceDoc(out, doc []byte) []byte {
	const field = `"doc":"` + docMark + `"`
	at := bytes.Index(out, []byte(field))
	if at < 0 {
		panic("state: the record's encoding has no head field")
	}
	at += len(`"doc":"`)
	spliced := make([]byte, 0, len(out)-len(docMark)+base64.StdEncoding.EncodedLen(len(doc)))
	spliced = append(spliced, out[:at]...)
	spliced = base64.StdEncoding.AppendEncode(spliced, doc)
	return append(spliced, out[at+len(docMark):]...)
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

// followerSeen is the anchor and head version of follower.json with the SHA-256 of its file, so that a Save decodes the file,
// at the cost of several copies of a 4 MiB head, only when its hash is not the one this store last read or wrote.
type followerSeen struct {
	sum     [sha256.Size]byte
	anchor  policydoc.Anchor
	version uint64
}

// remember keeps what the store holds of follower.json after it read or wrote b. The anchor's Keys slice is shared with saved, which
// is safe because only head reads seen back and MaySave reads no keys.
func (s *Store) remember(b []byte, saved policydoc.Saved) {
	s.seen = &followerSeen{sum: sha256.Sum256(b), anchor: saved.Anchor, version: saved.Version}
}

func (f followerStore) Load(ctx context.Context) (policydoc.Saved, bool, error) {
	b, ok, err := f.s.load(ctx, followerName)
	if err != nil || !ok {
		return policydoc.Saved{}, false, err
	}
	saved, err := decodeFollower(b)
	if err != nil {
		return policydoc.Saved{}, false, damaged(followerName, err)
	}
	f.s.remember(b, saved)
	return saved, true, nil
}

// head is [followerStore.Load] for the anchor and the head's version only, taken from the cached record when the file's
// hash is the one that this store saw last.
func (f followerStore) head(ctx context.Context) (policydoc.Saved, bool, error) {
	b, ok, err := f.s.load(ctx, followerName)
	if err != nil || !ok {
		return policydoc.Saved{}, false, err
	}
	if seen := f.s.seen; seen != nil && seen.sum == sha256.Sum256(b) {
		return policydoc.Saved{Anchor: seen.anchor, Version: seen.version}, true, nil
	}
	saved, err := decodeFollower(b)
	if err != nil {
		return policydoc.Saved{}, false, damaged(followerName, err)
	}
	f.s.remember(b, saved)
	return saved, true, nil
}

// Save is the compare-and-save of [policydoc.Store], whose compare is [anchororder.MaySave]. A record that does not pass is
// [policydoc.ErrChain] and a damaged one is [ErrDamaged], and both are left as they were. The state lock makes the compare and
// the write 1 step.
func (f followerStore) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	cur, ok, err := f.head(ctx)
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
	s.seen = nil // a write that fails part way leaves a file that nothing here knows
	if err = s.put(ctx, followerName, b, err); err == nil {
		s.remember(b, saved)
	}
	return err
}

func (s *Store) DropFollower(ctx context.Context) error { return s.remove(ctx, followerName) }
