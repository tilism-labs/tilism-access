package bundle

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// PackNarrowing splits entries into narrowing records, in request order, each filled up to the byte cap of a narrowing
// record. The coordinator and the CLI both call it, so a retried request builds the same records with the same IDs. It
// refuses an empty list, an entry that is no legal entry, an entry that holds `of`, and an entry that alone does not
// fit a record.
func PackNarrowing(tenant, scope string, ts uint64, entries []Target) ([]Revocation, error) {
	if len(entries) == 0 {
		return nil, refuse(ErrInvalid, "no entries to pack")
	}
	maxBytes := limitsFor(KindRevokeNarrowing).MaxBytes
	newRecord := func(add []Target) Revocation {
		return Revocation{Tenant: tenant, Role: roleOf(KindRevokeNarrowing), Scope: scope, TS: ts, Add: NewList(add...)}
	}

	// A record's size is its fixed part plus each entry, with 1 comma between each pair. The check of each record below
	// measures the real bytes, so a rule of the encoding that broke this sum would be an error and never a record over the
	// cap.
	first, err := encodedLen(&entries[0])
	if err != nil {
		return nil, fmt.Errorf("entry 0: %w", err)
	}
	withFirst, err := encodedLen(newRecord(entries[:1]))
	if err != nil {
		return nil, err
	}
	fixed := withFirst - first

	var out []Revocation
	var cur []Target
	size := 0
	flush := func() error {
		r := newRecord(cur)
		if _, _, err := NewWriterDraft(KindRevokeNarrowing, r); err != nil {
			return fmt.Errorf("record %d: %w", len(out), err)
		}
		out = append(out, r)
		cur, size = nil, 0
		return nil
	}
	for i := range entries {
		if err := validateTarget(entries[i]); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		n, err := encodedLen(&entries[i])
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		if fixed+n > maxBytes {
			return nil, refuse(ErrLimit, "entry %d is %d bytes, and a record holds %d with its other fields", i, n, maxBytes)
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
		cur = append(cur, entries[i])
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
