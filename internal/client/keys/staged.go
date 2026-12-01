package keys

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	KindKeyAdd     = "key-add"
	KindKeyMove    = "key-move"
	KindReadKey    = "read-key"
	KindKeyRemove  = "key-remove"
	KindThreshold  = "threshold"
	KindPolicyEdit = "policy-edit"
	KindSealKey    = "seal-key"
)

// PolicyEditID and SealKeyID are the change_id of the kinds that the run holds at most once.
const (
	PolicyEditID = "policy-edit"
	SealKeyID    = "seal-key"
)

const idDigits = 32

// StagedChange is a change that waits for the next publish. Label is "" and Threshold is 0 where the JSON document has them
// null.
type StagedChange struct {
	ID, Kind, Label string
	Threshold       uint64
}

// keyDigest is the first [idDigits] lower-case hexadecimal digits of the SHA-256 of the key's wire bytes, the hash that its
// SHA256 fingerprint spells. It hashes the wire form and not [sshsig.SecretID]'s name, which for a security key is not that
// form.
func keyDigest(line string) (string, error) {
	k, err := names.KeyLine(line)
	if err != nil {
		return "", fmt.Errorf("keys: a staged key: %w", err)
	}
	sum := sha256.Sum256(k.Marshal())
	return hex.EncodeToString(sum[:])[:idDigits], nil
}

// KeyChangeID is the change_id of a staged admin key, a staged read key or a key that moves this device's signing. It binds the
// key and nothing else, so it stays the same across reruns.
func KeyChangeID(line string) (string, error) { return prefixed("k-", line) }

func MarkedChangeID(line string) (string, error) { return prefixed("d-", line) }

func prefixed(prefix, line string) (string, error) {
	d, err := keyDigest(line)
	if err != nil {
		return "", err
	}
	return prefix + d, nil
}

func ThresholdChangeID(n uint64) string { return "t-" + strconv.FormatUint(n, 10) }

// ErrDuplicateChange is a state that names 1 change twice, such as 2 entries with 1 ID, 2 staged twins of 1 security key, or a
// staged sk admin key beside the plain read key on the same point. A run could not tell which it signs.
var ErrDuplicateChange = errors.New("the owner state stages 1 change twice")

var errNoReadKeyDevice = errors.New("keys: the staged read key has no admin key on this device to name its device")

// changeList refuses an ID that it holds already and a key line whose secret an earlier line holds, because the state
// clears and marks keys by secret, so 2 spellings of 1 secret are 1 change that would have 2 IDs.
type changeList struct {
	list  []StagedChange
	seen  map[string]bool
	lines map[string][]string
}

func (l *changeList) add(kind, label, line string, id func(string) (string, error)) error {
	v, err := id(line)
	if err != nil {
		return err
	}
	prefix, _, _ := strings.Cut(v, "-")
	if containsKey(l.lines[prefix], line) {
		return fmt.Errorf("%w: %s names the key of an earlier entry", ErrDuplicateChange, v)
	}
	if l.lines == nil {
		l.lines = map[string][]string{}
	}
	l.lines[prefix] = append(l.lines[prefix], line)
	return l.append(StagedChange{ID: v, Kind: kind, Label: label})
}

// append adds c, or refuses it as [ErrDuplicateChange] when an earlier entry has its ID.
func (l *changeList) append(c StagedChange) error {
	if l.seen[c.ID] {
		return fmt.Errorf("%w: %s", ErrDuplicateChange, c.ID)
	}
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	l.seen[c.ID] = true
	l.list = append(l.list, c)
	return nil
}

// StagedChanges are the changes that state.json decides against head, in order: the staged admin keys in the order of s.Keys,
// this device's read key, the marked keys in the order that they were marked, and the threshold. A marked admin key's read keys
// have no entry of their own. A state that stages 1 change twice is [ErrDuplicateChange].
func (s State) StagedChanges(head policydoc.Doc) ([]StagedChange, error) {
	var l changeList
	for _, k := range s.Keys {
		if k.Staged {
			if err := l.add(KindKeyAdd, k.Label, k.Pub, KeyChangeID); err != nil {
				return nil, err
			}
		}
	}
	if _, held := ownReadKey(s, head); s.ReadKeyStaged && !held {
		label := s.SignerLabel()
		if label == "" {
			return nil, errNoReadKeyDevice
		}
		if err := l.add(KindReadKey, label, s.ReadKey, KeyChangeID); err != nil {
			return nil, err
		}
	}
	if err := s.markedChanges(head, &l); err != nil {
		return nil, err
	}
	if s.Require != 0 && s.Require != head.AdminThreshold {
		if err := l.append(StagedChange{ID: ThresholdChangeID(s.Require), Kind: KindThreshold, Threshold: s.Require}); err != nil {
			return nil, err
		}
	}
	return l.list, nil
}

// RemovedChanges are the `key-remove` entries of a pair from head to next: 1 for each admin key of head that next lacks, and 1
// for each read key that next lacks whose device keeps its admin key, with the IDs of marks ([MarkedChangeID]).
func RemovedChanges(head, next policydoc.Doc) ([]StagedChange, error) {
	var kept []string
	for _, a := range next.AdminKeys.All() {
		kept = append(kept, a.Key)
	}
	for _, r := range next.ReadKeys.All() {
		kept = append(kept, r.Key)
	}
	var s State
	for _, a := range head.AdminKeys.All() {
		if !containsKey(kept, a.Key) {
			s.Removing = append(s.Removing, a.Key)
		}
	}
	for _, r := range head.ReadKeys.All() {
		if !containsKey(kept, r.Key) {
			s.Removing = append(s.Removing, r.Key)
		}
	}
	var l changeList
	if err := s.markedChanges(head, &l); err != nil {
		return nil, err
	}
	return l.list, nil
}

func (s State) markedChanges(head policydoc.Doc, l *changeList) error {
	gone := map[string]bool{}
	for _, a := range head.AdminKeys.All() {
		if s.IsRemoving(a.Key) {
			gone[a.Label] = true
		}
	}
	for _, line := range s.Removing {
		if label, ok := markedLabel(head, line, gone); ok {
			if err := l.add(KindKeyRemove, label, line, MarkedChangeID); err != nil {
				return err
			}
		}
	}
	return nil
}

// markedLabel is the label that head gives the marked key of line and whether the key has an entry of its own. A key is matched
// by [sshsig.SecretID], as [State.IsRemoving] matches it, so a security key's line marks the head's twin of it.
func markedLabel(head policydoc.Doc, line string, gone map[string]bool) (label string, ok bool) {
	marked := []string{line}
	for _, a := range head.AdminKeys.All() {
		if containsKey(marked, a.Key) {
			return a.Label, true
		}
	}
	for _, r := range head.ReadKeys.All() {
		if containsKey(marked, r.Key) {
			return r.Device, !gone[r.Device]
		}
	}
	return "", false
}

// SealKeyStaged is whether a publish that follows head has this device's seal key to write: [State.GainsSealKey], an admin
// threshold of 1 at most, because only a pair whose need is 1 is signed for a seal key, and a seal key that differs from
// head's ([State.SealKeyDiffers]).
func (s State) SealKeyStaged(head policydoc.Doc) bool {
	return s.GainsSealKey(head) && head.AdminThreshold <= 1 && s.SealKeyDiffers(head)
}
