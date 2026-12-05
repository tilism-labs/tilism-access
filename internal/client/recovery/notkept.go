package recovery

import (
	"maps"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Device is the 2 keys of the device that runs a change, which are kept whatever the base lists: the admin key that it
// signs with, and its read key with the seal key that its signer answers, "" for none.
type Device struct {
	Admin, Read, Seal string
}

// NotKept lists each key of policy that a recovery today would not keep, in the order of policy's sections. A base below the
// walk's anchor, a cut history or no base keeps only the device's 2 keys, which lists every other key, and never fewer.
func NotKept(policy policydoc.Doc, h History, base Base, own Device) []Key {
	kept := own.idsIn(policy)
	if base.Version != 0 && base.Version >= h.Anchor && !h.Cut {
		maps.Copy(kept, h.keptSince(base.Version))
	}
	var out []Key
	for _, k := range keysOf(policy) {
		if !kept[k.id()] {
			out = append(out, k)
		}
	}
	return out
}

// keptSince are the identities of the keys that the version at base holds and that no kept step after it drops. base is at
// or above h.Anchor and h is not cut.
func (h History) keptSince(base uint64) map[string]bool {
	kept := maps.Clone(h.base)
	for _, st := range h.Steps {
		if st.Version <= base {
			for _, k := range st.Added {
				kept[k.id()] = true
			}
		}
		for _, k := range st.Removed {
			delete(kept, k.id())
		}
	}
	return kept
}

// idsIn are the identities of d's keys in policy: its admin key, and its read key only when policy gives it the admin key's
// label as its device and d's seal key.
func (d Device) idsIn(policy policydoc.Doc) map[string]bool {
	ids := map[string]bool{}
	admin := Key{Kind: Admin, Line: d.Admin}
	label := ""
	for _, k := range policy.AdminKeys.All() {
		if secretOf(k.Key) == secretOf(d.Admin) {
			ids[admin.id()], label = true, k.Label
		}
	}
	for _, k := range policy.ReadKeys.All() {
		if label != "" && k.Device == label && k.SealKey == d.Seal && secretOf(k.Key) == secretOf(d.Read) {
			ids[Key{Kind: Read, Line: d.Read}.id()] = true
		}
	}
	return ids
}
