package policydoc

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

// MaxWalk is the most versions that 1 call of [Follower.Advance] verifies, so a reader that is far behind does not hold
// 1 call for the whole history. The cap never refuses a version, so it cannot hold back a revocation that a later
// version carries.
const MaxWalk = 64

// Signed is a policy document as the coordinator stores it: the canonical bytes that were signed and the armored SSHSIG
// signatures over them, at most 16.
type Signed struct {
	Doc  []byte
	Sigs [][]byte
}

// Saved is the record that a [Store] keeps: the anchor and, once the reader has enrolled, its head. Signers are the key
// lines that verified the head, kept because a restart verifies it again and the store no longer holds its predecessor.
type Saved struct {
	Anchor  Anchor
	Version uint64
	Signed  Signed
	Signers []string
}

// Fetch returns the stored document of version, or ok false when the coordinator holds none. A fetch reads at most
// [MaxDocument] bytes of document and at most 16 signatures of at most 16 KiB each, and refuses a reply over either,
// because the follower can refuse a document only after the fetch has read it.
type Fetch func(ctx context.Context, version uint64) (s Signed, ok bool, err error)

// Store keeps the reader's single [Saved] record of the anchor and the head. Save replaces it only when its anchor has the
// version and hash of s.Anchor and it holds a head at version held (0 for none), and otherwise returns an error that wraps
// [ErrChain]. The compare and the write are 1 step under a lock, and a crash leaves the old record or the new one, never a
// torn one.
type Store interface {
	Load(ctx context.Context) (s Saved, ok bool, err error)
	Save(ctx context.Context, held uint64, s Saved) error
}

// Follower is the 1 reader of the policy chain that the approver, the agent and the owner's tool share, and is not safe for
// concurrent use. A document becomes the head only through [CheckFirst] or [checkWalk], except the head that [NewFollower]
// restores, which the store decides.
type Follower struct {
	anchor Anchor
	v      sigdoc.Verifier
	fetch  Fetch
	store  Store
	head   *Parsed
	walk   int
}

// NewFollower loads the store's record and verifies its saved head again with the keys saved beside it. It refuses with
// [ErrInvalid] a missing record, an anchor that names no version, a record whose Version is not its head's, and a nil
// verifier, fetch or store. It refuses with [ErrChain] a head below the anchor's version or at it with another hash.
func NewFollower(ctx context.Context, v sigdoc.Verifier, fetch Fetch, store Store) (*Follower, error) {
	if v == nil || fetch == nil || store == nil {
		return nil, refuse(ErrInvalid, "a follower needs a verifier, a fetch and a store")
	}
	saved, ok, err := store.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("policydoc: load the saved record: %w", err)
	}
	if !ok {
		return nil, refuse(ErrInvalid, "the store holds no anchor, which only the owner's device writes")
	}
	anchor := saved.Anchor
	if err := CheckAnchor(anchor); err != nil {
		return nil, err
	}
	if anchor.Version == 0 {
		return nil, refuse(ErrInvalid, "the anchor names no version, and a follower starts from the document that its anchor names")
	}
	f := &Follower{anchor: anchor, v: v, fetch: fetch, store: store, walk: MaxWalk}
	var got uint64
	if len(saved.Signed.Doc) != 0 {
		keys, err := keysOf(saved.Signers)
		if err != nil {
			return nil, fmt.Errorf("policydoc: the saved head's signers: %w", err)
		}
		head, err := f.verify(ctx, keys, saved.Signed)
		if err != nil {
			return nil, fmt.Errorf("policydoc: the saved head: %w", err)
		}
		got = head.Doc().Version
		switch {
		case got < anchor.Version:
			return nil, refuse(ErrChain, "the saved head is version %d, below the anchor's %d", got, anchor.Version)
		case got == anchor.Version && head.Hash() != anchor.Hash:
			return nil, refuse(ErrChain, "the saved head at the anchor's version %d hashes to %s, and the anchor names %s", got, head.Hash(), anchor.Hash)
		}
		f.head = &head
	}
	if saved.Version != got {
		return nil, refuse(ErrInvalid, "the record names version %d, and its head is version %d", saved.Version, got)
	}
	return f, nil
}

// Head is the newest document that the follower has verified, with ok false before the first [Follower.Advance] that
// succeeds. An expired head is refused with [ErrExpired], because a coordinator that withholds the next version leaves
// the expiry as the only bound on how long a revoked key is trusted.
func (f *Follower) Head(now time.Time) (head Parsed, ok bool, err error) {
	if f.head == nil {
		return Parsed{}, false, nil
	}
	if err := expiry(f.head.Doc(), now); err != nil {
		return Parsed{}, false, err
	}
	return *f.head, true, nil
}

// Held is the head that the follower holds, expired or not, with ok false before the first [Follower.Advance] that
// succeeds. It is only for following toward, and building, the successor of the held head; a caller that acts on the head
// calls [Follower.Head].
func (f *Follower) Held() (head Parsed, ok bool) {
	if f.head == nil {
		return Parsed{}, false
	}
	return *f.head, true
}

// Advance brings the head up to the newest version that the coordinator serves, or [MaxWalk] versions further, saves the
// head after each version it verifies, and reports more when the cap stopped the walk. A save that the store refuses
// ([ErrChain]) leaves the follower at its old head for good, and the caller makes a new follower from the store.
func (f *Follower) Advance(ctx context.Context, now time.Time) (more bool, err error) {
	if err := f.start(ctx, now); err != nil {
		return false, err
	}
	for range f.walk {
		head := *f.head
		next, ok, err := f.get(ctx, head.Doc().Version+1)
		if err != nil || !ok {
			return false, err
		}
		p, err := f.verify(ctx, NamespaceKeys(head.Doc()), next)
		if err != nil {
			return false, err
		}
		if err := checkWalk(head, p); err != nil {
			return false, err
		}
		if err := f.adopt(ctx, next, p); err != nil {
			return false, err
		}
	}
	return true, nil
}

// start enrols at the anchored document when the follower holds no head, and otherwise confirms that the coordinator still
// serves the held head's bytes.
func (f *Follower) start(ctx context.Context, now time.Time) error {
	if f.head != nil {
		held := f.head.Doc().Version
		s, err := f.getHeld(ctx, held)
		if err == nil && !bytes.Equal(s.Doc, f.head.Bytes()) {
			err = refuse(ErrChain, "the coordinator serves another document as version %d than the one this reader verified", held)
		}
		return err
	}
	s, err := f.getHeld(ctx, f.anchor.Version)
	if err != nil {
		return err
	}
	keys, err := keysOf(f.anchor.Keys)
	if err != nil {
		return err
	}
	p, err := f.verify(ctx, keys, s)
	if err != nil {
		return err
	}
	if err := CheckFirst(p, f.anchor, now); err != nil {
		return err
	}
	return f.adopt(ctx, s, p)
}

func (f *Follower) get(ctx context.Context, version uint64) (Signed, bool, error) {
	s, ok, err := f.fetch(ctx, version)
	if err != nil {
		return Signed{}, false, fmt.Errorf("policydoc: fetch version %d: %w", version, err)
	}
	return s, ok, nil
}

func (f *Follower) getHeld(ctx context.Context, version uint64) (Signed, error) {
	s, ok, err := f.get(ctx, version)
	if err == nil && !ok {
		err = refuse(ErrChain, "the coordinator holds no version %d, which this reader starts from", version)
	}
	return s, err
}

// verify is the only way from fetched or saved bytes to a [Parsed] here: [sigdoc.Verify] caps the size and checks the
// signatures against keys with 1 as the least, and [Parse] decodes the bytes that were verified.
func (f *Follower) verify(ctx context.Context, keys []ssh.PublicKey, s Signed) (Parsed, error) {
	kind := sigdoc.Kind{Package: "policydoc", Namespace: Namespace, MaxBytes: MaxDocument}
	_, v, err := sigdoc.Verify(ctx, f.v, keys, 1, kind, s.Doc, s.Sigs, func(verified []byte) ([]byte, error) { return verified, nil })
	if err != nil {
		return Parsed{}, err
	}
	return Parse(v)
}

// adopt takes p as the head only once the store has it, so that the follower never holds a head that a restart would
// lose. The store refuses a save whose anchor or head is not the follower's, so an overtaken or re-anchored reader
// cannot move the record backwards.
func (f *Follower) adopt(ctx context.Context, s Signed, p Parsed) error {
	var held uint64
	if f.head != nil {
		held = f.head.Doc().Version
	}
	signers := make([]string, 0, len(p.Keys()))
	for _, k := range p.Keys() {
		signers = append(signers, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}
	saved := Saved{Anchor: f.anchor, Version: p.Doc().Version, Signed: Signed{Doc: p.Bytes(), Sigs: s.Sigs}, Signers: signers}
	if err := f.store.Save(ctx, held, saved); err != nil {
		return fmt.Errorf("policydoc: save version %d: %w", p.Doc().Version, err)
	}
	f.head = &p
	return nil
}
