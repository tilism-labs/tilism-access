package recovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Link is 1 version of the policy chain as tilism verified it: what the base of [FindBase] reads of the version, and no
// document. It is not a [Step], because FindBase also makes Links for fetched versions that the recorder never saw, and a
// Step holds no hash, `previous` or recovery keys.
type Link struct {
	Version        uint64
	Hash, Previous string
	// Signers are the key lines of the keys whose signatures tilism verified when it followed the version. A signature that
	// the coordinator merged into the version after that follow is not one of them, so the signers are taken from here and
	// never from what it serves now.
	Signers  []string
	Recovery []string
}

// Base is what [FindBase] found: the base of the chain, or how far back the chain reached when it found none.
type Base struct {
	// Version and Hash are the base's version and the hash of its document. They are 0 and "" when the chain does not
	// reach back to version 1, which leaves no base.
	Version uint64
	Hash    string
	// Reached is the lowest version that tilism verified by its `previous` hash and its signers. It is 1 when there is a
	// base.
	Reached uint64
}

// FindBase finds the base of a removal or a recovery from held, the verified chain oldest first up to the head, and lost,
// the key lines of the lost keys. It fetches and verifies every version below held's oldest, and a version that is not
// served or fails a check stops the walk with no base above it. A held that is empty, starts at version 0 or breaks its
// links is [policydoc.ErrInvalid].
func FindBase(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, held []Link, lost []string) (Base, error) {
	if err := checkHeld(held); err != nil {
		return Base{}, err
	}
	below, err := linksBelow(ctx, v, fetch, held[0])
	if err != nil {
		return Base{}, err
	}
	chain := slices.Concat(below, held)
	if chain[0].Version != 1 {
		return Base{Reached: chain[0].Version}, nil
	}
	base := lastBase(chain, adminIDs(lost))
	return Base{Version: base.Version, Hash: base.Hash, Reached: 1}, nil
}

// checkHeld refuses a held that [FindBase] can't read as 1 chain, because the walk down starts 1 version below held's
// oldest, which version 0 would wrap.
func checkHeld(held []Link) error {
	switch {
	case len(held) == 0:
		return fmt.Errorf("recovery: there is no verified chain to find the base on: %w", policydoc.ErrInvalid)
	case held[0].Version == 0:
		return fmt.Errorf("recovery: the verified chain starts at version 0, and a policy chain starts at 1: %w", policydoc.ErrInvalid)
	}
	for i, l := range held[1:] {
		if prev := held[i]; l.Version != prev.Version+1 || l.Previous != prev.Hash {
			return fmt.Errorf("recovery: version %d of the verified chain does not follow its version %d: %w", l.Version, prev.Version, policydoc.ErrInvalid)
		}
	}
	return nil
}

func lastBase(chain []Link, lost map[string]bool) Link {
	base := chain[0]
	run := adminIDs(base.Recovery)
	for _, l := range chain[1:] {
		isBase := l.signedByRun(run, lost)
		if isBase {
			base = l
		}
		run = l.runAfter(run, isBase)
	}
	return base
}

func (l Link) signedByRun(run, lost map[string]bool) bool {
	return slices.ContainsFunc(l.Signers, func(line string) bool {
		id := Key{Kind: Admin, Line: line}.id()
		return run[id] && !lost[id]
	})
}

// runAfter is the run of the recovery keys after l, given run before it. A key that l does not list leaves the run, and
// only a base starts a key's run again.
func (l Link) runAfter(run map[string]bool, isBase bool) map[string]bool {
	next := make(map[string]bool, len(l.Recovery))
	for id := range adminIDs(l.Recovery) {
		next[id] = isBase || run[id]
	}
	return next
}

func adminIDs(lines []string) map[string]bool {
	set := make(map[string]bool, len(lines))
	for _, line := range lines {
		set[Key{Kind: Admin, Line: line}.id()] = true
	}
	return set
}

// linksBelow are the verified links of the versions below oldest, oldest first, and each version has to hash to the
// `previous` of the version above it and be at its place. The links stop above the first version that is not served or
// fails a check.
func linksBelow(ctx context.Context, v sigdoc.Verifier, fetch policydoc.Fetch, oldest Link) ([]Link, error) {
	var links []Link
	var above *served
	want := oldest.Previous
	for version := oldest.Version - 1; version > 0; version-- {
		at, ok, err := servedAt(ctx, fetch, version, want)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if above != nil {
			l, ok, err := above.verifiedUnder(ctx, v, &at.doc)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			links = append(links, l)
		}
		above, want = &at, at.doc.Previous
	}
	if above != nil && above.doc.Version == 1 {
		l, ok, err := above.verifiedUnder(ctx, v, nil)
		if err != nil {
			return nil, err
		}
		if ok {
			links = append(links, l)
		}
	}
	slices.Reverse(links)
	return links, nil
}

// served is a version as the coordinator serves it, whose bytes hash to what the version above it names, and its document.
type served struct {
	signed policydoc.Signed
	doc    policydoc.Doc
}

// servedAt is the coordinator's version, which has to hash to want, decode and be at that version, and ok false when the
// coordinator holds none or serves one that fails a check. Its signatures are not read here.
func servedAt(ctx context.Context, fetch policydoc.Fetch, version uint64, want string) (served, bool, error) {
	s, ok, err := fetch(ctx, version)
	if err != nil {
		return served{}, false, fmt.Errorf("recovery: ask the coordination service for policy version %d: %w", version, err)
	}
	if !ok || policydoc.Hash(s.Doc) != want {
		return served{}, false, nil
	}
	draft, err := policydoc.ParseDraft(s.Doc)
	if err != nil || draft.DraftDoc().Version != version {
		return served{}, false, nil //nolint:nilerr // a served document that doesn't decode fails a check, which is ok false
	}
	return served{signed: s, doc: draft.DraftDoc()}, true, nil
}

// verifiedUnder is the link of s with the signers that verify it under prev's admin keys, as the follower verifies a
// version that it walks, so that no version the follower takes stops the walk here. It copies chainWalk.verified and
// selfAnchor in internal/signer/followchain.go, so a change there is made here too.
func (s served) verifiedUnder(ctx context.Context, v sigdoc.Verifier, prev *policydoc.Doc) (Link, bool, error) {
	admitting := policydoc.NamespaceKeys(s.doc)
	if prev != nil {
		admitting = policydoc.NamespaceKeys(*prev)
	}
	sigs, err := sshsig.Merge(policydoc.Namespace, policydoc.MaySign(admitting, s.doc), s.signed.Doc, s.signed.Sigs, nil)
	var p policydoc.Parsed
	if err == nil {
		p, err = policydoc.Admit(ctx, v, admitting, 1, policydoc.Signed{Doc: s.signed.Doc, Sigs: sigs})
	}
	if err == nil && prev != nil {
		err = policydoc.Shortfall(*prev, p.Doc(), p.Keys())
	}
	if err == nil && prev == nil {
		err = policydoc.CheckFirst(p, selfAnchor(p), time.Time{})
	}
	switch {
	case ctx.Err() != nil:
		return Link{}, false, ctx.Err()
	case errors.Is(err, sshsig.ErrCannotVerify):
		return Link{}, false, fmt.Errorf("recovery: verify policy version %d: %w", s.doc.Version, err)
	case err != nil:
		return Link{}, false, nil //nolint:nilerr // signatures that don't verify the version are ok false, not a failed check
	}
	keys := p.Keys()
	if prev != nil {
		keys = neededRecoverySigners(*prev, p.Doc(), keys)
	}
	signers := make([]string, 0, len(keys))
	for _, k := range keys {
		signers = append(signers, keyLine(k))
	}
	return Link{Version: s.doc.Version, Hash: p.Hash(), Previous: s.doc.Previous, Signers: signers, Recovery: s.doc.RecoveryKeys()}, true, nil
}

// neededRecoverySigners is signers without each recovery key of prev whose signature the change from prev to next does
// not need. The coordinator can merge a recovery key's signature into a version it holds, so a signature that the version
// passes without may never have been made by the owner.
func neededRecoverySigners(prev, next policydoc.Doc, signers []ssh.PublicKey) []ssh.PublicKey {
	recovery := adminIDs(prev.RecoveryKeys())
	var kept []ssh.PublicKey
	for i, k := range signers {
		if recovery[Key{Kind: Admin, Line: keyLine(k)}.id()] {
			rest := slices.Concat(signers[:i:i], signers[i+1:])
			if policydoc.Shortfall(prev, next, rest) == nil {
				continue
			}
		}
		kept = append(kept, k)
	}
	return kept
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func selfAnchor(p policydoc.Parsed) policydoc.Anchor {
	doc := p.Doc()
	a := policydoc.Anchor{Threshold: int(doc.AdminThreshold), Version: doc.Version, Hash: p.Hash()} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range doc.AdminKeys.All() {
		a.Keys = append(a.Keys, k.Key)
	}
	return a
}
