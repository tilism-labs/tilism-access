package signer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Chain is what this device holds of the owner's policy chain when it brings a helper to the head that it signs on
// ([FollowChain]).
type Chain struct {
	// Head and HeadHash are the version and the hash of the head that this device followed, on which it builds what it
	// signs.
	Head     uint64
	HeadHash string
	// At is the chain's document at a version from 1 to Head, as the coordination service serves it. [FollowChain] asks it
	// for each version at most twice, so it holds no more than the documents of 1 request at a time, however far behind the
	// helper is.
	At func(version uint64) (Entry, error)
	// Bases are the bases of the bundles that the publish carries, 1 run each: the owner document that the run starts
	// from, then the delegated documents above it, oldest first, so that each run ends with its bundle's base.
	Bases [][]Entry
	// Admit is [policydoc.Admit] with a need of 1 under the verifier of the caller ([Admitting]), which verifies each
	// policy that [FollowChain] sends. With a nil Admit nothing is verified, so no policy is sent.
	Admit func(admitting []ssh.PublicKey, s policydoc.Signed) (policydoc.Parsed, error)
}

func Admitting(ctx context.Context, v sigdoc.Verifier) func(admitting []ssh.PublicKey, s policydoc.Signed) (policydoc.Parsed, error) {
	return func(admitting []ssh.PublicKey, s policydoc.Signed) (policydoc.Parsed, error) {
		return policydoc.Admit(ctx, v, admitting, 1, s)
	}
}

// FollowChain brings the helper behind s to c's head before the caller signs on that head, sending the bases only after the
// call that reached the head, since a call that moves the baseline drops them. A helper that keeps no baseline is
// [ErrFollowUnsupported], which the caller goes on from, and only documents that this device verified are compared or sent.
// Other errors stop the caller, which signs nothing, and a stop that the helper's `forget-first-publish` may clear is a
// [*HeldError].
func FollowChain(s ssh.Signer, c Chain) error {
	held, err := Follow(s, FollowRequest{})
	if err != nil {
		return err
	}
	return FollowFrom(s, c, held)
}

// FollowFrom is [FollowChain] after its first call, for a caller that already holds the answer, such as a recovery. It
// returns nil at once for a helper that holds neither a baseline nor an anchor.
func FollowFrom(s ssh.Signer, c Chain, held Held) error {
	if held.None() {
		return nil
	}
	w := chainWalk{Chain: c, links: LinksOf(c), s: s, held: held}
	if err := w.toHead(); err != nil {
		return err
	}
	return w.sendBases()
}

// ChainLinks is the hash of each version of a chain from its head down, as [FollowChain] reads them, for testing a recorded
// publish against the chain without sending the helper anything. It keeps no document and is not safe for concurrent use.
type ChainLinks struct {
	chain  Chain
	hashes []string
	below  string
}

// LinksOf is the links of c's chain, which reads nothing until [ChainLinks.Hash] asks.
func LinksOf(c Chain) *ChainLinks { return &ChainLinks{chain: c} }

// Hash is the hash of the chain's document at version, linked by `previous` hashes down from the head that this device
// verified. A version that does not hash to what the version above names is [ErrServedOffChain], and an error of the
// chain's At is returned as it is.
func (l *ChainLinks) Hash(ctx context.Context, version uint64) (string, error) {
	head := l.chain.Head
	if version == 0 || version > head {
		return "", fmt.Errorf("signer: version %d is not in the chain that this device followed, which holds versions 1 to %d", version, head)
	}
	for uint64(len(l.hashes)) <= head-version {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		v, want := head-uint64(len(l.hashes)), l.below
		if v == head {
			want = l.chain.HeadHash
		}
		e, err := l.chain.At(v)
		if err != nil {
			return "", err
		}
		d, err := policydoc.ParseDraft(e.Doc)
		switch {
		case v == head && policydoc.Hash(e.Doc) != want:
			return "", fmt.Errorf("%w: it serves another document as version %d than the head that this device followed", ErrServedOffChain, v)
		case policydoc.Hash(e.Doc) != want:
			return "", fmt.Errorf("%w: its version %d is not the `previous` of its version %d, so it is not the version %d that this device verified", ErrServedOffChain, v, v+1, v)
		case err != nil:
			return "", fmt.Errorf("%w: its version %d does not decode: %w", ErrServedOffChain, v, err)
		case d.DraftDoc().Version != v:
			return "", fmt.Errorf("%w: it serves version %d of the chain as version %d", ErrServedOffChain, d.DraftDoc().Version, v)
		}
		l.hashes, l.below = append(l.hashes, want), d.DraftDoc().Previous
	}
	return l.hashes[head-version], nil
}

// chainWalk is 1 run of [FollowChain]. It keeps the helper's first answer and the chain's links, and no document.
type chainWalk struct {
	Chain
	links *ChainLinks
	s     ssh.Signer
	held  Held
}

func (w *chainWalk) hash(version uint64) (string, error) {
	return w.links.Hash(context.Background(), version)
}

// at is the chain's document at version, which has to be the one whose hash [chainWalk.hash] read on the way down.
func (w *chainWalk) at(version uint64) (Entry, policydoc.Doc, error) {
	want, err := w.hash(version)
	if err != nil {
		return Entry{}, policydoc.Doc{}, err
	}
	e, err := w.At(version)
	if err != nil {
		return Entry{}, policydoc.Doc{}, err
	}
	if policydoc.Hash(e.Doc) != want {
		return Entry{}, policydoc.Doc{}, fmt.Errorf("%w: it served version %d again as another document than the one that links to the head", ErrServedOffChain, version)
	}
	d, err := policydoc.ParseDraft(e.Doc)
	if err != nil {
		return Entry{}, policydoc.Doc{}, fmt.Errorf("%w: its version %d does not decode: %w", ErrServedOffChain, version, err)
	}
	return e, d.DraftDoc(), nil
}

// VerifyStep checks 1 version of the policy chain as a follower verifies it, and [FollowChain] and the recovery's base
// walk both run it so that they never disagree on a version. It decodes s.Doc itself, because version 1 is admitted by its
// own keys. Only an error that wraps [sshsig.ErrCannotVerify] says nothing about the version; every other error is a
// version that the chain's keys did not sign.
func VerifyStep(admit func(admitting []ssh.PublicKey, s policydoc.Signed) (policydoc.Parsed, error), s policydoc.Signed, prev *policydoc.Doc) (policydoc.Parsed, [][]byte, error) {
	if admit == nil {
		return policydoc.Parsed{}, nil, fmt.Errorf("signer: there is no verifier for the policy chain: %w", sshsig.ErrCannotVerify)
	}
	draft, err := policydoc.ParseDraft(s.Doc)
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	doc := draft.DraftDoc()
	admitting := policydoc.NamespaceKeys(doc)
	if prev != nil {
		admitting = policydoc.NamespaceKeys(*prev)
	}
	sigs, err := sshsig.Merge(policydoc.Namespace, policydoc.MaySign(admitting, doc), s.Doc, s.Sigs, nil)
	var p policydoc.Parsed
	if err == nil {
		p, err = admit(admitting, policydoc.Signed{Doc: s.Doc, Sigs: sigs})
	}
	if err == nil && prev != nil {
		err = policydoc.Shortfall(*prev, p.Doc(), p.Keys())
	}
	if err == nil && prev == nil {
		err = policydoc.CheckFirst(p, selfAnchor(p), time.Time{})
	}
	if err != nil {
		return policydoc.Parsed{}, nil, err
	}
	return p, sigs, nil
}

func (w *chainWalk) verified(e Entry, doc policydoc.Doc, prev *policydoc.Doc) (Entry, error) {
	_, sigs, err := VerifyStep(w.Admit, policydoc.Signed{Doc: e.Doc, Sigs: e.Sigs}, prev)
	switch {
	case errors.Is(err, sshsig.ErrCannotVerify):
		return Entry{}, fmt.Errorf("%w: version %d, so nothing was sent, and a rerun can help: %w", ErrCannotVerifyChain, doc.Version, err)
	case err != nil:
		return Entry{}, fmt.Errorf("%w: its version %d carries no signatures that verify it on the chain: %w", ErrServedOffChain, doc.Version, err)
	}
	return Entry{Doc: e.Doc, Sigs: sigs}, nil
}

func selfAnchor(p policydoc.Parsed) policydoc.Anchor {
	doc := p.Doc()
	a := policydoc.Anchor{Threshold: int(doc.AdminThreshold), Version: doc.Version, Hash: p.Hash()} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range doc.AdminKeys.All() {
		a.Keys = append(a.Keys, k.Key)
	}
	return a
}

// toHead sends the policies from what the helper holds up to the head, until the helper's answer names the head. A recovery
// baseline that the chain does not hold is stopped before anything is sent.
func (w *chainWalk) toHead() error {
	held := w.held
	switch {
	case held.Version > w.Head && held.Anchor:
		return fmt.Errorf("%w: the device token that it read names version %d, and this device followed the chain to version %d. Run the command again once the coordination service serves version %d", ErrHelperAhead, held.Version, w.Head, held.Version)
	case held.Version > w.Head && held.Recovery:
		return &HeldError{held, fmt.Errorf("%w: it holds a recovery publish at version %d, and this device followed the chain to version %d", ErrRecoveryNotOnChain, held.Version, w.Head)}
	case held.Version > w.Head:
		return &HeldError{held, fmt.Errorf("%w: it holds version %d, and this device followed the chain to version %d", ErrHelperAhead, held.Version, w.Head)}
	}
	hash, err := w.hash(held.Version)
	if err != nil {
		return err
	}
	onChain := hash == held.Hash
	switch {
	case held.Anchor && !onChain:
		// The chain's document there links to the head whatever checks of a first document it would fail, so it is the
		// owner's, and the anchor is not.
		return fmt.Errorf("%w: the device token that the helper read names version %d with another hash than the chain's document at that version, which links to the head that this device verified. The owner carried the token's hash into the helper, so no rerun brings it onto this chain", ErrOffChain, held.Version)
	case held.Recovery && !onChain:
		return &HeldError{held, fmt.Errorf("%w: it holds a recovery publish at version %d with another hash than the chain's document at that version", ErrRecoveryNotOnChain, held.Version)}
	}
	// A policy baseline on the chain has the walk start after it. An anchor's own document, and the chain's document at a
	// recovery baseline or at a baseline that is not on the chain, are sent for the helper to take.
	holdsIt := onChain && !held.Anchor && !held.Recovery
	if holdsIt && held.Version == w.Head {
		return nil
	}
	from := held.Version
	if holdsIt {
		from++
	}
	return w.sendPolicies(from)
}

func (w *chainWalk) sendPolicies(from uint64) error {
	var prev *policydoc.Doc
	if from > 1 {
		_, doc, err := w.at(from - 1)
		if err != nil {
			return err
		}
		prev = &doc
	}
	var req FollowRequest
	size, first := 0, from
	for v := from; v <= w.Head; v++ {
		e, doc, err := w.at(v)
		if err == nil {
			e, err = w.verified(e, doc, prev)
		}
		if err != nil {
			return err
		}
		if len(req.Policies) == MaxFollowPolicies || (len(req.Policies) > 0 && size+e.framedSize() > followBytes) {
			if err := w.send(req, first, v-1); err != nil {
				return err
			}
			req, size, first = FollowRequest{}, 0, v
		}
		req.Policies, size, prev = append(req.Policies, e), size+e.framedSize(), &doc
	}
	return w.send(req, first, w.Head)
}

// send sends req, which holds the chain's documents from version first to version last, and holds the answer to naming
// last and its hash as a policy, so that a walk always moves forward. A refusal that names a fork at a version of req is
// [ErrOffChain], or a [HeldError] when it names the version, 2 or above, of the helper's first `policy` answer, as is an
// unconfirmed recovery. Any other refusal is returned as it is.
func (w *chainWalk) send(req FollowRequest, first, last uint64) error {
	h, err := Follow(w.s, req)
	var fork forkError
	switch {
	case errors.As(err, &fork) && fork.version >= first && fork.version <= last:
		off := fmt.Errorf("%w: the helper holds another document as version %d than the one that this device verified and sent, and refused that one as a fork: %w", ErrOffChain, fork.version, err)
		if fork.version == w.held.Version && fork.version >= 2 && !w.held.Anchor && !w.held.Recovery {
			return &HeldError{w.held, off}
		}
		return off
	case errors.Is(err, ErrRecoveryNotOnChain):
		return &HeldError{w.held, err}
	case err != nil:
		return err
	}
	want, err := w.hash(last)
	if err != nil {
		return err
	}
	if !h.isPolicy(last, want) {
		return fmt.Errorf("%w: follow was sent the chain up to version %d and answered with %s", ErrHelperOutput, last, h)
	}
	return nil
}

// sendBases sends each run of Bases that fits 1 request, packed into as few requests as the caps allow, and holds each
// answer to the head.
func (w *chainWalk) sendBases() error {
	var req FollowRequest
	size := 0
	send := func() error {
		if len(req.Grants) == 0 {
			return nil
		}
		held, err := Follow(w.s, req)
		if err == nil && !held.isPolicy(w.Head, w.HeadHash) {
			err = fmt.Errorf("%w: follow was sent the bases at the head, version %d, and answered with %s", ErrHelperOutput, w.Head, held)
		}
		req, size = FollowRequest{}, 0
		return err
	}
	for _, run := range w.Bases {
		run, n, fits := sendable(run)
		if !fits {
			continue
		}
		if len(req.Grants)+len(run) > MaxFollowGrants || size+n > followBytes {
			if err := send(); err != nil {
				return err
			}
		}
		req.Grants, size = append(req.Grants, run...), size+n
	}
	return send()
}

// followBytes is the most bytes of entries that [FollowChain] puts in 1 request, [MaxFollowBytes]; a test lowers it.
var followBytes = MaxFollowBytes

// sendable prunes each entry of run to the signatures that a helper reads in its namespace ([sshsig.Prune]), so that 1
// extra signature never makes a helper answer `bad follow framing`. It returns false for a run that does not fit 1 request
// or has an entry with no such signature.
func sendable(run []Entry) ([]Entry, int, bool) {
	if len(run) == 0 || len(run) > MaxFollowGrants {
		return nil, 0, false
	}
	out, n := make([]Entry, 0, len(run)), 0
	for i, e := range run {
		ns := bundle.NamespaceGrantsDelegated
		if i == 0 {
			ns = bundle.NamespaceGrants
		}
		e = Entry{Doc: e.Doc, Sigs: sshsig.Prune(ns, e.Doc, e.Sigs)}
		if e.check() != nil {
			return nil, 0, false
		}
		out, n = append(out, e), n+e.framedSize()
	}
	return out, n, n <= followBytes
}
