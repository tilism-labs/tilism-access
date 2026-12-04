package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// ErrNoKeyList is the answer for a recovery whose key has no list in what the coordination service gave, so the key can't
// start a recovery. The coordination service's own word is no list that a reader may take instead.
var ErrNoKeyList = errors.New("join: the coordination service holds no key list that this key signed, so this key can't start a recovery. A key signs its list when the account's first policy is published, and an account made before that can't be recovered with it")

// ErrOtherTenant is the cause of a walk from no head that reaches a policy of another tenant than the one that the walk is
// for. Each refusal wraps it beside [policydoc.ErrChain], so every other reader still reads a chain that does not follow.
var ErrOtherTenant = errors.New("join: it is another account's")

// AnchorAt is the anchor of a reader that holds no head and names the policy that it starts from. It refuses bytes that are
// not the document that hash names with [policydoc.ErrChain] before it decodes them, so the keys of the anchor are never the
// coordination service's word. The signatures are not checked here; [policydoc.CheckFirst] checks them in the first step of
// a walk ([FollowFrom]).
func AnchorAt(ctx context.Context, fetch policydoc.Fetch, version uint64, hash string) (policydoc.Anchor, policydoc.Doc, error) {
	if version == 0 || !names.ValidPreviousHash(hash) {
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: an anchor is a version from 1 and the sha256: hash of its policy, not version %d with hash %q: %w", version, hash, policydoc.ErrInvalid)
	}
	s, ok, err := fetch(ctx, version)
	switch {
	case err != nil:
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: ask the coordination service for policy version %d: %w", version, err)
	case !ok:
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: the coordination service holds no policy version %d, which the anchor names: %w", version, policydoc.ErrChain)
	case len(s.Doc) > policydoc.MaxDocument:
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: the policy version %d is %d bytes, over the %d that a policy may have: %w", version, len(s.Doc), policydoc.MaxDocument, policydoc.ErrLimit)
	}
	if got := policydoc.Hash(s.Doc); got != hash {
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: the coordination service served policy version %d as bytes that hash to %s, and the anchor names %s: %w", version, got, hash, policydoc.ErrChain)
	}
	draft, err := policydoc.ParseDraft(s.Doc)
	if err != nil {
		return policydoc.Anchor{}, policydoc.Doc{}, fmt.Errorf("join: the policy that the anchor names: %w", err)
	}
	doc := draft.DraftDoc()
	anchor := anchorOf(doc, version, hash)
	if err := policydoc.CheckAnchor(anchor); err != nil {
		return policydoc.Anchor{}, policydoc.Doc{}, err
	}
	return anchor, doc, nil
}

func anchorOf(doc policydoc.Doc, version uint64, hash string) policydoc.Anchor {
	anchor := policydoc.Anchor{Threshold: int(doc.AdminThreshold), Version: version, Hash: hash} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range doc.AdminKeys.All() {
		anchor.Keys = append(anchor.Keys, k.Key)
	}
	return anchor
}

// Anchor is where a new device's walk of the owner's chain starts: the version and hash of a policy, and the tenant whose
// chain it is.
type Anchor struct {
	Version uint64
	Hash    string
	Tenant  string
}

// OffChain reports whether err, a refusal of the new device's walk from the anchor a, shows that the device is off the
// owner's chain. That is only when served carries the anchor's hash and fails a check of its bytes alone, so that a
// coordinator can't turn a fault of its own into a revoke of an honest key.
func OffChain(err error, served policydoc.Signed, a Anchor) (forkAt uint64, ok bool) {
	version, hash := a.Version, a.Hash
	if err == nil || policydoc.Hash(served.Doc) != hash {
		return 0, false
	}
	draft, parseErr := policydoc.ParseDraft(served.Doc)
	if parseErr != nil {
		return 0, false
	}
	doc := draft.DraftDoc()
	if doc.Tenant == a.Tenant && doc.Version == version && policydoc.CheckAnchor(anchorOf(doc, version, hash)) == nil {
		return 0, false
	}
	return version, true
}

// AnchorFromKeyList is the anchor of a device that recovers with the admin key held. Of lists it takes the 1 that held signed,
// and refuses with [ErrNoKeyList] when none did, with [policydoc.ErrChain] when more than 1 did or the list is not exactly the
// list that the policy gives, and with [ErrOtherTenant] when it is not for tenant. The key in the anchor is no trusted key
// until [FollowFrom] has walked from it to the head.
func AnchorFromKeyList(ctx context.Context, v sigdoc.Verifier, lists []*commonv1.Entry, held ssh.PublicKey, tenant string, fetch policydoc.Fetch) (policydoc.Anchor, error) {
	if held == nil {
		return policydoc.Anchor{}, fmt.Errorf("join: a recovery needs the key that it recovers with: %w", policydoc.ErrInvalid)
	}
	if len(lists) > bundle.MaxAdminKeys {
		return policydoc.Anchor{}, fmt.Errorf("join: the coordination service gave %d key lists, over the %d that a policy has admin keys: %w", len(lists), bundle.MaxAdminKeys, policydoc.ErrLimit)
	}
	entry, kl, err := listOf(ctx, v, lists, held)
	if err != nil {
		return policydoc.Anchor{}, err
	}
	if kl.Tenant != tenant {
		return policydoc.Anchor{}, fmt.Errorf("join: the key list that this key signed is for tenant %q, and this account is %q: %w: %w", kl.Tenant, tenant, ErrOtherTenant, policydoc.ErrChain)
	}
	anchor, doc, err := AnchorAt(ctx, fetch, kl.Version, kl.Policy)
	if err != nil {
		return policydoc.Anchor{}, err
	}
	if !slices.ContainsFunc(policydoc.NamespaceKeys(doc), func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), held.Marshal()) }) {
		return policydoc.Anchor{}, fmt.Errorf("join: this key is no admin key of policy version %d, which its key list names: %w", kl.Version, policydoc.ErrChain)
	}
	want, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, kl.Policy))
	if err != nil {
		return policydoc.Anchor{}, fmt.Errorf("join: the key list of policy version %d: %w", kl.Version, err)
	}
	if !bytes.Equal(want, entry.GetObject()) {
		return policydoc.Anchor{}, fmt.Errorf("join: the key list that this key signed is not the key list of the policy version %d that it names: %w", kl.Version, policydoc.ErrChain)
	}
	return anchor, nil
}

// listOf returns the entry of lists that held signed, with its decoded list. An entry another key signed is skipped; one
// that does not hold exactly 1 signature, or fails any other check, is the refusal.
func listOf(ctx context.Context, v sigdoc.Verifier, lists []*commonv1.Entry, held ssh.PublicKey) (*commonv1.Entry, policydoc.KeyList, error) {
	var (
		found *commonv1.Entry
		kl    policydoc.KeyList
	)
	for _, e := range lists {
		sigs := e.GetSigs()
		if len(sigs) != 1 {
			return nil, policydoc.KeyList{}, fmt.Errorf("join: a key list from the coordination service holds %d signatures, and it holds 1: %w", len(sigs), policydoc.ErrInvalid)
		}
		got, _, err := policydoc.VerifyKeyList(ctx, v, []ssh.PublicKey{held}, e.GetObject(), sigs[0])
		switch {
		case errors.Is(err, sshsig.ErrUntrustedKey):
			continue
		case err != nil:
			return nil, policydoc.KeyList{}, fmt.Errorf("join: a key list from the coordination service: %w", err)
		case found != nil:
			return nil, policydoc.KeyList{}, fmt.Errorf("join: the coordination service gave 2 key lists that this key signed, and a key has 1: %w", policydoc.ErrChain)
		}
		found, kl = e, got
	}
	if found == nil {
		return nil, policydoc.KeyList{}, ErrNoKeyList
	}
	return found, kl, nil
}

// FollowFrom walks from the anchor a to the newest head that fetch serves and returns it, the 1 way that a reader with no head comes to hold one.
// The store must hold exactly the anchor and no head, else [policydoc.ErrInvalid], so a caller that retries a failed walk makes a new store. An
// expired head is [policydoc.ErrExpired] and a head not of tenant is [ErrOtherTenant] and [policydoc.ErrChain].
func FollowFrom(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, store policydoc.Store, a policydoc.Anchor, tenant string, now time.Time) (policydoc.Parsed, error) {
	if store == nil {
		return policydoc.Parsed{}, fmt.Errorf("join: a walk needs a store: %w", policydoc.ErrInvalid)
	}
	saved, ok, err := store.Load(ctx)
	switch {
	case err != nil:
		return policydoc.Parsed{}, fmt.Errorf("join: load the store of the walk: %w", err)
	case !ok:
		return policydoc.Parsed{}, fmt.Errorf("join: the store holds no anchor, and the caller writes the anchor that this walk starts from: %w", policydoc.ErrInvalid)
	case saved.Version != 0 || len(saved.Signed.Doc) != 0:
		return policydoc.Parsed{}, fmt.Errorf("join: the store holds a head at version %d, and a walk from an anchor starts from a store that holds none: %w", saved.Version, policydoc.ErrInvalid)
	case !sameAnchor(saved.Anchor, a):
		return policydoc.Parsed{}, fmt.Errorf("join: the store holds another anchor than the one this walk starts from: %w", policydoc.ErrInvalid)
	}
	return Walk(ctx, v, fetch, store, tenant, now)
}

// Walk is the walk of [FollowFrom] from whatever record store holds: the anchor alone, or a head that the caller vouches for. A head above the
// anchor's version is the caller's word, so a caller that resumes owns the check that the walk ends on the head that it expects.
func Walk(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, store policydoc.Store, tenant string, now time.Time) (policydoc.Parsed, error) {
	if tenant == "" {
		return policydoc.Parsed{}, fmt.Errorf("join: a walk needs the tenant that it walks for: %w", policydoc.ErrInvalid)
	}
	f, err := policydoc.NewFollower(ctx, v, fetch, store)
	if err != nil {
		return policydoc.Parsed{}, fmt.Errorf("join: the policy can't be followed: %w", err)
	}
	for more := true; more; {
		if more, err = f.Advance(ctx, now); err != nil {
			return policydoc.Parsed{}, fmt.Errorf("join: the policy can't be followed: %w", err)
		}
	}
	head, ok, err := f.Head(now)
	switch {
	case err != nil:
		return policydoc.Parsed{}, fmt.Errorf("join: the newest policy that the coordination service serves: %w", err)
	case !ok:
		return policydoc.Parsed{}, errors.New("join: the follower holds no policy after it advanced")
	case head.Doc().Tenant != tenant:
		return policydoc.Parsed{}, fmt.Errorf("join: the policy that the walk ends on is for tenant %q, and this walk is for %q: %w: %w", head.Doc().Tenant, tenant, ErrOtherTenant, policydoc.ErrChain)
	}
	return head, nil
}

func sameAnchor(a, b policydoc.Anchor) bool {
	return a.Version == b.Version && a.Hash == b.Hash && a.Threshold == b.Threshold && slices.Equal(a.Keys, b.Keys)
}
