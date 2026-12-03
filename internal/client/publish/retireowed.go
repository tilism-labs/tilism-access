package publish

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// maxOwedFile bounds [localstate.OwedRetiresFile]. A write past it records no more records as shown, which costs the owner
// a prompt and never hides a record.
const maxOwedFile = 4 << 20

// owedDrop is a dropped key that signs records, whose review this device runs while a server of the head can still take its
// records. It is unique by Role and Key.
type owedDrop struct {
	Role string `json:"role"`
	Key  string `json:"key"`
	// Label is the admin key's label or the read key's device in the policy that dropped it, and "" for the narrowing key and
	// a delegate's key.
	Label string `json:"label,omitempty"`
	// Version is the version of the head that dropped the key. [owedRetires.withDrops] reads it to tell a drop that it has seen
	// from a later one that drops the key again.
	Version uint64 `json:"version"`
}

// shownRecord is a record that this device showed the owner in a review, with the servers of the head that it showed it on,
// so that the record never prompts twice for 1 server on 1 device.
type shownRecord struct {
	ID      string   `json:"id"`
	Servers []string `json:"servers"`
}

// owedRetires holds in Shown only records that the last pass took.
type owedRetires struct {
	Owed  []owedDrop    `json:"owed"`
	Shown []shownRecord `json:"shown"`
}

func (p Publisher) maxOwed() int { return cmp.Or(p.owedFileOverride, maxOwedFile) }

// loadOwed reads the file that holds what this device reviews, held to limit bytes. A file that is not there owes nothing,
// and one that does not decode or holds an entry no run could have made is an error that names the file, and nothing is
// retired from it.
func loadOwed(owner string, limit int) (owedRetires, error) {
	path := filepath.Join(owner, localstate.OwedRetiresFile)
	raw, err := localstate.ReadFile(path, int64(limit))
	if errors.Is(err, fs.ErrNotExist) {
		return owedRetires{}, nil
	}
	if err != nil {
		return owedRetires{}, fmt.Errorf("%s can't be read, so no records are retired from it: %w", path, err)
	}
	var f owedRetires
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return owedRetires{}, fmt.Errorf("%s is not a record this Tilism Access reads, so no records are retired from it: %w", path, err)
	}
	for i, d := range f.Owed {
		if _, err := d.dropped(); err != nil {
			return owedRetires{}, fmt.Errorf("%s: entry %d: %w, so no records are retired from it", path, i, err)
		}
		if slices.ContainsFunc(f.Owed[:i], func(e owedDrop) bool { return e.Role == d.Role && e.Key == d.Key }) {
			return owedRetires{}, fmt.Errorf("%s: entry %d repeats an earlier one, so no records are retired from it", path, i)
		}
	}
	return f, nil
}

// save writes f in place of the file, atomically, held to limit bytes: the shown records past what fits are left out, so that
// the owner is asked about them again. The caller holds the owner lock.
func (f owedRetires) save(owner string, limit int) error {
	raw, err := json.MarshalIndent(f, "", "  ")
	for err == nil && len(raw)+1 > limit && len(f.Shown) > 0 {
		f.Shown = f.Shown[:len(f.Shown)/2]
		raw, err = json.MarshalIndent(f, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("%s can't be written: %w", localstate.OwedRetiresFile, err)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.OwedRetiresFile), append(raw, '\n'))
}

func droppedLabel(head policydoc.Doc, role, line string) string {
	switch role {
	case "owner":
		for _, k := range head.AdminKeys.All() {
			if names.SameKey(k.Key, line) {
				return k.Label
			}
		}
	case "agent":
		for _, k := range head.ReadKeys.All() {
			if names.SameKey(k.Key, line) {
				return k.Device
			}
		}
	}
	return ""
}

// withDrops is f with each of drops owed, as dropped by the head next from head. A key that f holds from an earlier head is
// owed again as next's drop, and one from this head or a later one is left as it is, since the drop is the same one reached
// by another path.
func (f owedRetires) withDrops(drops []bundle.DroppedKey, head, next policydoc.Doc) owedRetires {
	out := owedRetires{Owed: slices.Clone(f.Owed), Shown: f.Shown}
	for _, d := range drops {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(d.Key)))
		label := droppedLabel(head, d.Role, line)
		entry := owedDrop{Role: d.Role, Key: line, Label: label, Version: next.Version}
		at := slices.IndexFunc(out.Owed, func(e owedDrop) bool { return e.Role == entry.Role && e.Key == entry.Key })
		switch {
		case at < 0:
			out.Owed = append(out.Owed, entry)
		case out.Owed[at].Version < next.Version:
			out.Owed[at] = entry
		}
	}
	return out
}

func (f owedRetires) without(cleared []owedDrop) owedRetires {
	return owedRetires{Owed: slices.DeleteFunc(slices.Clone(f.Owed), func(d owedDrop) bool { return slices.Contains(cleared, d) }), Shown: f.Shown}
}

func (d owedDrop) dropped() (bundle.DroppedKey, error) {
	id, delegated := strings.CutPrefix(d.Role, "delegated:")
	if !slices.Contains([]string{"owner", "narrowing", "agent"}, d.Role) && (!delegated || !names.ValidDelegationID(id)) {
		return bundle.DroppedKey{}, fmt.Errorf("the role %q is not one whose records are reviewed after a drop", d.Role)
	}
	k, err := names.KeyLine(d.Key)
	if err != nil {
		return bundle.DroppedKey{}, err
	}
	return bundle.DroppedKey{Role: d.Role, Key: k}, nil
}

// recordDrops makes the keys that next drops from head owed a review, in [localstate.OwedRetiresFile] held to limit bytes,
// under the owner lock that the caller holds. A zero head owes nothing, because no key was seen to go, and a caller that fails
// here records nothing, so the next run measures the same change again.
func recordDrops(owner string, limit int, head, next policydoc.Doc) error {
	drops := append(policydoc.DroppedSigningKeys(head, next), policydoc.DroppedDelegateKeys(head, next)...)
	if len(drops) == 0 {
		return nil
	}
	owed, err := loadOwed(owner, limit)
	if err != nil {
		return err
	}
	return owed.withDrops(drops, head, next).save(owner, limit)
}
