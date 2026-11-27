package bundle

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// PackNarrowing splits entries into narrowing records, in request order, each filled up to the byte cap of a narrowing
// record. The coordinator and the CLI both call it, so a retried request builds the same records with the same IDs. It
// refuses an empty list, an entry that is no legal entry, an entry that holds `of`, and an entry that alone does not
// fit a record.
func PackNarrowing(tenant, scope string, ts uint64, entries []Target) ([]Revocation, error) {
	return packEntryList(KindRevokeNarrowing, tenant, scope, ts, entries)
}

func packEntryList(kind Kind, tenant, scope string, ts uint64, entries []Target) ([]Revocation, error) {
	return packList(entryList, kind, tenant, scope, ts, entries)
}

// packRetires splits the IDs of the records that an owner retires into owner records, as [packEntryList] splits entries.
// About 880 IDs reach the byte cap, long before the 1,000 that [maxRecordEntries] allows.
func packRetires(tenant, scope string, ts uint64, ids []string) ([]Revocation, error) {
	return packList(retireList, KindRevokeOwner, tenant, scope, ts, ids)
}

const (
	maxNamedRecords = 256
	maxNamedBytes   = 16 << 20
)

// maxGroupIDs is the most IDs of 1 group of [PackRetires]: the named records of 1 `sign-record`, and never more than a
// record's lists hold.
const maxGroupIDs = min(maxNamedRecords, maxRecordEntries)

// RetireTarget is a record that a retire is to name: its ID, and Bytes, the length of its canonical bytes, which
// `sign-record` sends whole.
type RetireTarget struct {
	ID    string
	Bytes int
}

// PackRetires splits the records that an owner retires into groups that 1 call of `sign-record` can sign: at most 256 IDs
// and 16,777,216 bytes of the records they name. Targets are taken in ascending ID order, so every device packs the same
// groups. It refuses an empty list, a bad ID or size ([ErrInvalid]), and an ID given twice ([ErrDuplicateID]).
func PackRetires(targets []RetireTarget) ([][]string, error) {
	if len(targets) == 0 {
		return nil, refuse(ErrInvalid, "no retires to pack")
	}
	maxBytes := limitsFor(KindRevokeOwner).MaxBytes
	for i, t := range targets {
		if err := retireList.check(t.ID); err != nil {
			return nil, fmt.Errorf("retire %d: %w", i, err)
		}
		if t.Bytes < 1 || t.Bytes > maxBytes {
			return nil, refuse(ErrInvalid, "retire %d names a record of %d bytes, and a record is 1 to %d", i, t.Bytes, maxBytes)
		}
	}
	sorted := slices.SortedFunc(slices.Values(targets), func(a, b RetireTarget) int { return cmp.Compare(a.ID, b.ID) })
	var out [][]string
	var group []string
	size := 0
	for i, t := range sorted {
		if i > 0 && t.ID == sorted[i-1].ID {
			return nil, refuse(ErrDuplicateID, "record %s is retired twice", quote([]byte(t.ID)))
		}
		if len(group) == maxGroupIDs || size+t.Bytes > maxNamedBytes {
			out = append(out, group)
			group, size = nil, 0
		}
		group = append(group, t.ID)
		size += t.Bytes
	}
	return append(out, group), nil
}

type itemList[T any] struct {
	noun, plural string
	check        func(T) error
	size         func(T) (int, error)
	put          func(*Revocation, List[T])
}

var entryList = itemList[Target]{
	noun: "entry", plural: "entries",
	check: validateTarget,
	size:  func(t Target) (int, error) { return encodedLen(&t) },
	put:   func(r *Revocation, l List[Target]) { r.Add = l },
}

var retireList = itemList[string]{
	noun: "retire", plural: "retires",
	check: func(id string) error {
		if !names.ValidPreviousHash(id) {
			return refuse(ErrInvalid, "%s is not sha256: and 64 hex digits", quote([]byte(id)))
		}
		return nil
	},
	// An ID that passes check is plain ASCII, which JSON writes between 2 quotes and nothing else.
	size: func(id string) (int, error) { return len(id) + 2, nil },
	put:  func(r *Revocation, l List[string]) { r.Retire = l },
}

// packList splits items into records of kind, in order, and fills each record up to the byte cap of its kind. It
// refuses an empty list, an item that fails the list's check or alone does not fit a record, and a record that the
// draft check refuses, and the error names the position.
func packList[T any](l itemList[T], kind Kind, tenant, scope string, ts uint64, items []T) ([]Revocation, error) {
	if len(items) == 0 {
		return nil, refuse(ErrInvalid, "no %s to pack", l.plural)
	}
	maxBytes := limitsFor(kind).MaxBytes
	newRecord := func(of []T) Revocation {
		r := Revocation{Tenant: tenant, Role: roleOf(kind), Scope: scope, TS: ts}
		l.put(&r, NewList(of...))
		return r
	}

	// A record's size is its fixed part plus each item, with 1 comma between each pair. The check of each record below
	// measures the real bytes, so a rule of the encoding that broke this sum would be an error and never a record over the
	// cap.
	if err := l.check(items[0]); err != nil {
		return nil, fmt.Errorf("%s 0: %w", l.noun, err)
	}
	first, err := l.size(items[0])
	if err != nil {
		return nil, fmt.Errorf("%s 0: %w", l.noun, err)
	}
	withFirst, err := encodedLen(newRecord(items[:1]))
	if err != nil {
		return nil, err
	}
	fixed := withFirst - first

	out := make([]Revocation, 0, 1)
	var cur []T
	size := 0
	flush := func() error {
		r := newRecord(cur)
		if _, _, err := NewWriterDraft(kind, r); err != nil {
			return fmt.Errorf("record %d: %w", len(out), err)
		}
		out = append(out, r)
		cur, size = nil, 0
		return nil
	}
	for i, item := range items {
		if err := l.check(item); err != nil {
			return nil, fmt.Errorf("%s %d: %w", l.noun, i, err)
		}
		n, err := l.size(item)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", l.noun, i, err)
		}
		if fixed+n > maxBytes {
			return nil, refuse(ErrLimit, "%s %d is %d bytes, and a record holds %d with its other fields", l.noun, i, n, maxBytes)
		}
		if len(cur) > 0 && size+1+n > maxBytes {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		if len(cur) == 0 {
			size = fixed + n
		} else {
			size += 1 + n
		}
		cur = append(cur, item)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func encodedLen(v any) (int, error) {
	raw, err := canon.Encode(v)
	return len(raw), err
}
