package bundle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"maps"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Footprint is what a refusal with [ErrScope] or [ErrQuorum] of a non-owner record rests on, read from the record
// alone: its role and what that role's rule reads of its entries. A host judges such a record again only under a grants
// document that gives it another basis.
type Footprint struct {
	role           string
	cas, keys, ids []string
}

func FootprintOf(rev Revocation) (Footprint, error) {
	items, err := newItems(rev)
	if err != nil {
		return Footprint{}, err
	}
	return footprint(rev.Role, items), nil
}

func ReadFootprint(namespace string, raw []byte) (Footprint, error) {
	rev, items, err := readRecord(namespace, raw)
	if err != nil {
		return Footprint{}, err
	}
	return footprint(rev.Role, items), nil
}

// footprint keeps of items what [scope.check] reads for role, and it changes with that rule.
func footprint(role string, items []item) Footprint {
	f := Footprint{role: role}
	delegate := strings.HasPrefix(role, delegatedPrefix)
	for _, it := range items {
		switch {
		case role == "agent" && it.kind == tKey:
			f.keys = append(f.keys, sshsig.SecretID(it.key))
		case role == "agent" && it.kind == tID:
			f.ids = append(f.ids, it.id)
			f.cas = append(f.cas, blob(it.ca))
		case role == "narrowing" && it.kind != tKey, delegate && (it.kind == tSerial || it.kind == tID):
			f.cas = append(f.cas, blob(it.ca))
		}
	}
	for _, s := range []*[]string{&f.cas, &f.keys, &f.ids} {
		slices.Sort(*s)
		*s = slices.Compact(*s)
	}
	return f
}

// Bases gives the basis of a refusal with Scope or Quorum under 1 grants document: a digest of what the document says
// of each part of a footprint.
type Bases struct {
	s     scope
	roles map[string][sha256.Size]byte
}

func NewBases(g Grants) *Bases {
	return &Bases{s: newScope(g), roles: map[string][sha256.Size]byte{}}
}

func (b *Bases) Of(f Footprint) string {
	h := sha256.New()
	role := b.role(f.role)
	h.Write(role[:])
	for _, ca := range f.cas {
		h.Write(flag(b.caMay(f.role, ca)))
	}
	for _, k := range f.keys {
		h.Write(flag(b.s.agentSecrets[k]))
	}
	for _, id := range f.ids {
		h.Write(flag(b.s.agentNames[id]))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (b *Bases) caMay(role, ca string) bool {
	class, delegation := b.s.classifyBlob(ca)
	switch role {
	case "narrowing":
		return class == caRoutine
	case "agent":
		return class == caRoutine || class == caDelegate
	}
	id, _ := strings.CutPrefix(role, delegatedPrefix)
	return class == caDelegate && delegation == id
}

func (b *Bases) role(role string) [sha256.Size]byte {
	if sum, ok := b.roles[role]; ok {
		return sum
	}
	h := sha256.New()
	keys, err := b.s.roleKeys(role)
	if err != nil {
		h.Write([]byte{0}) // a key set starts with 1, so a role with no keys never reads as one with an empty set
	} else {
		h.Write(binary.BigEndian.AppendUint32([]byte{1}, uint32(len(keys)))) //nolint:gosec // G115: a document holds at most a few thousand keys
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			writeString(h, k)
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	b.roles[role] = sum
	return sum
}

func writeString(h hash.Hash, s string) {
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s)))) //nolint:gosec // G115: a key blob is far below 4 GiB
	h.Write([]byte(s))
}

func flag(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}
