package keys

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Follow moves the admin keys of s to head, the policy that the owner's follower holds: it adds head's keys that s lacks,
// and drops keys that head does not hold unless they are staged. The caller holds the owner lock and saves.
func (s *State) Follow(head policydoc.Doc, raw []byte) error {
	held := make(map[string]bool, head.AdminKeys.Len())
	for _, a := range head.AdminKeys.All() {
		held[secretID(a.Key)] = true
	}
	kept, have := make([]Key, 0, len(s.Keys)), map[string]bool{}
	for _, k := range s.Keys {
		id := secretID(k.Pub)
		if !k.Staged && !held[id] {
			continue
		}
		have[id] = true
		kept = append(kept, k)
	}
	for _, a := range head.AdminKeys.All() {
		pub, err := names.KeyLine(a.Key)
		if err != nil {
			return fmt.Errorf("keys: the admin key %s of the policy: %w", a.Label, err)
		}
		if id := sshsig.SecretID(pub); !have[id] {
			kept, have[id] = append(kept, Key{Label: a.Label, Pub: keyLine(pub), Storage: kindDevice, Kind: kindDevice}), true
		}
	}
	heldRead := make(map[string]bool, head.ReadKeys.Len())
	for _, r := range head.ReadKeys.All() {
		heldRead[secretID(r.Key)] = true
	}
	s.Removing = slices.DeleteFunc(s.Removing, func(line string) bool { id := secretID(line); return !held[id] && !heldRead[id] })
	s.Keys = kept
	s.Accepted(head, raw)
	return nil
}

// Anchor is what the owner's follower is anchored on when it has no record yet: the head that s recorded, with the keys of s
// that are not staged and the threshold recorded with the head. s must record a head.
func (s *State) Anchor() policydoc.Anchor {
	return s.anchorAt(s.Head.Version, s.Head.Hash, s.headThreshold())
}

// FirstAnchor is the anchor of a device that stored no head, for the version 1 whose hash is hash: this device's admin keys
// that are not staged, and [FirstThreshold]. It admits only that document with those keys and threshold, so a version 1 that
// this device's keys do not make is refused.
func (s *State) FirstAnchor(hash string) policydoc.Anchor {
	return s.anchorAt(1, hash, FirstThreshold)
}

func (s *State) anchorAt(version uint64, hash string, threshold uint64) policydoc.Anchor {
	a := policydoc.Anchor{Threshold: int(threshold), Version: version, Hash: hash} //nolint:gosec // G115: the threshold is at most 15
	for _, k := range s.Keys {
		if !k.Staged {
			a.Keys = append(a.Keys, k.Pub)
		}
	}
	return a
}
