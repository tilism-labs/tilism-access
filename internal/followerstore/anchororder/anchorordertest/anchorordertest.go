// Package anchorordertest is the tables that every store of a policy record runs, so that the rules of [anchororder] are held
// against each store that applies them.
package anchorordertest

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type Store interface {
	policydoc.Store
	WriteAnchor(ctx context.Context, a policydoc.Anchor) error
}

var anchor = policydoc.Anchor{Keys: []string{"ssh-ed25519 AAAA", "ssh-ed25519 BBBB"}, Threshold: 2, Version: 3, Hash: "sha256:" + strings.Repeat("a", 64)}

func at(version uint64, hash string) policydoc.Anchor {
	return policydoc.Anchor{Keys: anchor.Keys, Threshold: anchor.Threshold, Version: version, Hash: hash}
}

func headAt(a policydoc.Anchor, v uint64, label string) policydoc.Saved {
	return policydoc.Saved{Anchor: a, Version: v, Signed: policydoc.Signed{Doc: []byte("document " + label), Sigs: [][]byte{[]byte("signature " + label)}},
		Signers: []string{"ssh-ed25519 CCCC"}}
}

func anchored(t *testing.T, s Store) {
	t.Helper()
	if err := s.WriteAnchor(t.Context(), anchor); err != nil {
		t.Fatal(err)
	}
}

func headed(t *testing.T, s Store) {
	t.Helper()
	anchored(t, s)
	if err := s.Save(t.Context(), 0, headAt(anchor, 5, "v5")); err != nil {
		t.Fatal(err)
	}
}

// RefusesAnAnchorThatDoesNotFollowTheRecord checks that an anchor that would send readers back or give the document other
// signers is refused with [policydoc.ErrChain] and leaves the record as it was, and that the record's own anchor again or a
// newer anchor replaces it with a record that has no head. fresh makes an empty store for each row.
func RefusesAnAnchorThatDoesNotFollowTheRecord(t *testing.T, fresh func(t *testing.T) Store) {
	t.Helper()
	otherKeys := policydoc.Anchor{Keys: []string{"ssh-ed25519 AAAA", "ssh-ed25519 DDDD"}, Threshold: anchor.Threshold, Version: anchor.Version, Hash: anchor.Hash}
	otherThreshold := policydoc.Anchor{Keys: anchor.Keys, Threshold: 1, Version: anchor.Version, Hash: anchor.Hash}
	for _, row := range []struct {
		name    string
		prepare func(*testing.T, Store)
		next    policydoc.Anchor
		refused bool
	}{
		{"an anchor below the record's anchor", anchored, at(2, anchor.Hash), true},
		{"an anchor below the record's head", headed, at(4, "sha256:"+strings.Repeat("d", 64)), true},
		{"an anchor at the record's anchor's version with another hash", anchored, at(3, "sha256:"+strings.Repeat("d", 64)), true},
		{"an anchor at the record's head's version with another hash", headed, at(5, "sha256:"+strings.Repeat("d", 64)), true},
		{"an anchor at the record's anchor's version and hash with other keys", anchored, otherKeys, true},
		{"an anchor at the record's anchor's version and hash with another threshold", anchored, otherThreshold, true},
		{"the record's own anchor again", anchored, anchor, false},
		{"an anchor above the record's head", headed, at(6, "sha256:"+strings.Repeat("e", 64)), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := fresh(t)
			row.prepare(t, s)
			before, _, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			err = s.WriteAnchor(t.Context(), row.next)
			after, ok, loadErr := s.Load(t.Context())
			switch {
			case loadErr != nil || !ok:
				t.Fatalf("Load after WriteAnchor = %v, %v; want the record", ok, loadErr)
			case row.refused && !errors.Is(err, policydoc.ErrChain):
				t.Errorf("WriteAnchor error = %v; want policydoc.ErrChain", err)
			case row.refused && !reflect.DeepEqual(before, after):
				t.Errorf("a refused anchor changed the record from %+v to %+v", before, after)
			case !row.refused && (err != nil || !reflect.DeepEqual(after, policydoc.Saved{Anchor: row.next})):
				t.Errorf("WriteAnchor = %v and the record is %+v; want an anchor-only record of %+v", err, after, row.next)
			}
		})
	}
}

// SavesOnlyForTheReaderThatHoldsTheRecord checks that a save replaces the record only when the record is there, its anchor
// has the saved record's version and hash, and its head is the one that the reader holds. Each refused row must be
// [policydoc.ErrChain] and leave the record as it was.
func SavesOnlyForTheReaderThatHoldsTheRecord(t *testing.T, fresh func(t *testing.T) Store) {
	t.Helper()
	other := at(anchor.Version, "sha256:"+strings.Repeat("b", 64))
	for _, row := range []struct {
		name    string
		prepare func(*testing.T, Store)
		held    uint64
		next    policydoc.Saved
		ok      bool
	}{
		{"a record with no head and the reader at none", anchored, 0, headAt(anchor, 4, "v4"), true},
		{"a store that holds no record", func(*testing.T, Store) {}, 0, policydoc.Saved{}, false},
		{"a save under another anchor version", anchored, 0, headAt(at(4, anchor.Hash), 4, "v4"), false},
		{"a save under another anchor hash", anchored, 0, headAt(other, 3, "v3"), false},
		{"a record whose head is not the one held", headed, 0, headAt(anchor, 6, "v6"), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := fresh(t)
			row.prepare(t, s)
			before, hadRecord, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			err = s.Save(t.Context(), row.held, row.next)
			after, hasRecord, loadErr := s.Load(t.Context())
			switch {
			case loadErr != nil:
				t.Fatalf("Load after Save = %v", loadErr)
			case row.ok && (err != nil || !hasRecord || !reflect.DeepEqual(after, row.next)):
				t.Errorf("Save = %v and the record is %+v; want %+v", err, after, row.next)
			case !row.ok && !errors.Is(err, policydoc.ErrChain):
				t.Errorf("Save error = %v; want policydoc.ErrChain", err)
			case !row.ok && (hasRecord != hadRecord || !reflect.DeepEqual(before, after)):
				t.Errorf("a refused save changed the record from %+v to %+v", before, after)
			}
		})
	}
}
