package publish

import (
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

// maxOwedFile bounds [localstate.OwedRetiresFile], which holds 1 short entry for each dropped key and so stays far below
// it.
const maxOwedFile = 1 << 20

// owedDrop is a dropped read key or delegate key whose records this device owes a retire after the publish that dropped it. It
// is unique by Role and Key.
type owedDrop struct {
	Role string `json:"role"`
	Key  string `json:"key"`
	// Version is the version of the head that dropped the key. [owedRetires.withDrops] reads it to tell a drop that it has seen
	// from a later one that drops the key again.
	Version uint64 `json:"version"`
	// AdminThreshold is the admin_threshold that decides whether the carry of the drop owns the key's records, whatever a
	// later head raises it to: that of the head that made the drop, or the lowest across a follow of several heads. It is
	// at least 1.
	AdminThreshold uint64 `json:"admin_threshold"`
	Declined       bool   `json:"declined,omitempty"`
}

type owedRetires struct {
	Owed []owedDrop `json:"owed"`
}

// loadOwed reads the file that holds what this device owes. A file that is not there owes nothing, and one that does not
// decode or holds an entry no run could have made is an error that names the file, and nothing is retired from it.
func loadOwed(owner string) (owedRetires, error) {
	path := filepath.Join(owner, localstate.OwedRetiresFile)
	raw, err := localstate.ReadFile(path, maxOwedFile)
	if errors.Is(err, fs.ErrNotExist) {
		return owedRetires{}, nil
	}
	if err != nil {
		return owedRetires{}, fmt.Errorf("%s can't be read, so no records are retired from it: %w", path, err)
	}
	var f owedRetires
	if err := localstate.DecodeJSON(raw, &f); err != nil {
		return owedRetires{}, fmt.Errorf("%s is not a record this tilism reads, so no records are retired from it: %w", path, err)
	}
	for i, d := range f.Owed {
		if _, err := d.dropped(); err != nil {
			return owedRetires{}, fmt.Errorf("%s: entry %d: %w, so no records are retired from it", path, i, err)
		}
		if slices.ContainsFunc(f.Owed[:i], func(e owedDrop) bool { return e.Role == d.Role && e.Key == d.Key }) {
			return owedRetires{}, fmt.Errorf("%s: entry %d repeats an earlier one, so no records are retired from it", path, i)
		}
		if d.AdminThreshold == 0 {
			return owedRetires{}, fmt.Errorf("%s: entry %d has no admin_threshold, so no records are retired from it", path, i)
		}
	}
	return f, nil
}

// save writes f in place of the file, atomically. The caller holds the owner lock.
func (f owedRetires) save(owner string) error {
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("%s can't be written: %w", localstate.OwedRetiresFile, err)
	}
	return localstate.WriteFile(filepath.Join(owner, localstate.OwedRetiresFile), append(raw, '\n'))
}

// withDrops is f with each of drops owed, as dropped by the head next at threshold. A key that f holds from an earlier head is
// owed again and no longer declined, because a new drop is unanswered, and one from this head or a later one is left as it is.
func (f owedRetires) withDrops(drops []bundle.DroppedKey, next policydoc.Doc, threshold uint64) owedRetires {
	out := owedRetires{Owed: slices.Clone(f.Owed)}
	for _, d := range drops {
		entry := owedDrop{Role: d.Role, Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(d.Key))), Version: next.Version, AdminThreshold: threshold}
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

func (f owedRetires) pending() []owedDrop {
	return slices.DeleteFunc(slices.Clone(f.Owed), func(d owedDrop) bool { return d.Declined })
}

func (f owedRetires) without(cleared []owedDrop) owedRetires {
	return owedRetires{Owed: slices.DeleteFunc(slices.Clone(f.Owed), func(d owedDrop) bool { return slices.Contains(cleared, d) })}
}

func (f owedRetires) declining(declined []owedDrop) owedRetires {
	out := owedRetires{Owed: slices.Clone(f.Owed)}
	for i, d := range out.Owed {
		out.Owed[i].Declined = d.Declined || slices.Contains(declined, d)
	}
	return out
}

func (d owedDrop) dropped() (bundle.DroppedKey, error) {
	if id, delegated := strings.CutPrefix(d.Role, "delegated:"); d.Role != "agent" && (!delegated || !names.ValidDelegationID(id)) {
		return bundle.DroppedKey{}, fmt.Errorf("the role %q is not one whose records are retired after a drop", d.Role)
	}
	k, err := names.KeyLine(d.Key)
	if err != nil {
		return bundle.DroppedKey{}, err
	}
	return bundle.DroppedKey{Role: d.Role, Key: k}, nil
}

// droppedAfter are the keys that the change from head to next drops and whose records the owner's tool retires: the read
// keys and the delegates' keys. Admin keys and the narrowing key are the carry's.
func droppedAfter(head, next policydoc.Doc) []bundle.DroppedKey {
	all := append(policydoc.DroppedSigningKeys(head, next), policydoc.DroppedDelegateKeys(head, next)...)
	return slices.DeleteFunc(all, func(d bundle.DroppedKey) bool { return d.Role == "owner" || d.Role == "narrowing" })
}

// recordDrops makes the keys that next drops from head owed at threshold, under the owner lock that the caller holds. A zero
// head owes nothing, because no key was seen to go, and a caller that fails here records nothing, so the next run measures the
// same change again.
func recordDrops(owner string, head, next policydoc.Doc, threshold uint64) error {
	drops := droppedAfter(head, next)
	if len(drops) == 0 {
		return nil
	}
	owed, err := loadOwed(owner)
	if err != nil {
		return err
	}
	return owed.withDrops(drops, next, threshold).save(owner)
}
