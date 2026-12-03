package keys

import (
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Follow moves the admin keys of s to head, a head that this device did not publish: it adds head's keys that s lacks, gives
// each key with no signer here its kind from head, drops keys that head does not hold, and clears [State.Removing] marks of
// keys that head no longer holds. The caller holds the owner lock and saves.
func (s *State) Follow(head policydoc.Doc, raw []byte) error {
	added, err := s.keysMissingFrom(head)
	if err != nil {
		return err
	}
	held := adminSecrets(head)
	heldRead := make(map[string]bool, head.ReadKeys.Len())
	for _, r := range head.ReadKeys.All() {
		heldRead[secretID(r.Key)] = true
	}
	s.Removing = slices.DeleteFunc(s.Removing, func(line string) bool { id := secretID(line); return !held[id] && !heldRead[id] })
	s.Accepted(head, raw)
	s.Keys = append(s.Keys, added...)
	kinds := make(map[string]string, head.AdminKeys.Len())
	for _, a := range head.AdminKeys.All() {
		kinds[secretID(a.Key)] = followedKind(a)
	}
	for i, k := range s.Keys {
		if kind, ok := kinds[secretID(k.Pub)]; ok && k.otherDevices() {
			s.Keys[i].Kind = kind
		}
	}
	return nil
}

// followedKind is [kindRecovery] when the verified head designates a as a recovery key, which is the owner's signed
// designation, and [kindDevice] otherwise, because every other kind is the other device's unverified report.
func followedKind(a policydoc.AdminKey) string {
	if a.Kind == policydoc.KindRecovery {
		return kindRecovery
	}
	return kindDevice
}

func (s *State) keysMissingFrom(head policydoc.Doc) ([]Key, error) {
	have := make(map[string]bool, len(s.Keys))
	for _, k := range s.Keys {
		have[secretID(k.Pub)] = true
	}
	var missing []Key
	for _, a := range head.AdminKeys.All() {
		pub, err := names.KeyLine(a.Key)
		if err != nil {
			return nil, fmt.Errorf("keys: the admin key %s of the policy: %w", a.Label, err)
		}
		if id := sshsig.SecretID(pub); !have[id] {
			missing, have[id] = append(missing, Key{Label: a.Label, Pub: keyLine(pub), Storage: kindDevice, Kind: kindDevice}), true
		}
	}
	return missing, nil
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
