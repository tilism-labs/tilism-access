package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// unrenderedName is the marker that something a render reads changed after the live generation was rendered; without it a
// failed render or a crash would leave a kept record out of the KRL for good. A file that does not read as written still
// asks for a render.
const unrenderedName = "unrendered.json"

// MarkUnrendered makes the unrendered marker ahead of a change that a render reads, so a crash between the 2 costs a render
// and never leaves a generation rendered without the change.
func (s *Store) MarkUnrendered(ctx context.Context) error {
	return s.put(ctx, unrenderedName, []byte("{}"), nil)
}

// KeepRecord stores the record in as v says, in place of any copy of the same ID. A readmissible refusal is kept with the
// basis v gives it, and one with none is an error. The unrendered marker is made before the record is written, so a crash
// never leaves a record that no render reads.
func (s *Store) KeepRecord(ctx context.Context, in verify.Signed, v verify.RecordVerdict) error {
	if !v.Kept {
		return errors.New("state: the verdict does not keep this record")
	}
	refused := v.Outcome == verify.Refused
	basis := ""
	if refused && verify.Readmissible(v.Reason) {
		if v.Basis == "" {
			return errors.New("state: the verdict refuses the record for a reason that a later document can change and gives no basis")
		}
		basis = v.Basis
	}
	return s.writeRecord(ctx, verify.Kept{Signed: in, Namespace: v.Namespace, Signers: v.Signers, Refused: refused, Scope: basis}, true)
}

// Admit makes the kept refused record id active, keeping its bytes and signers, after [verify.Checker.Readmit] admitted
// it. A record that is not kept is an error, and an active one stays as it is.
func (s *Store) Admit(ctx context.Context, id string) error {
	return s.rejudge(ctx, id, func(k *verify.Kept) { k.Refused, k.Scope = false, "" })
}

// Refuse keeps the refused record id refused with a readmission's new verdict: scope is the basis of a readmissible
// refusal, and "" for one that is never judged again. A record that is not kept is an error, and an active record is
// never demoted.
func (s *Store) Refuse(ctx context.Context, id, scope string) error {
	return s.rejudge(ctx, id, func(k *verify.Kept) { k.Scope = scope })
}

// rejudge writes the kept refused record id again with the verdict that judge sets. Only an admission makes the
// unrendered marker, since a record that stays refused renders as it did.
func (s *Store) rejudge(ctx context.Context, id string, judge func(*verify.Kept)) error {
	name := path.Join(recordsDir, id+recordSuffix)
	k, ok, err := read(ctx, s, name, verify.DecodeKept)
	switch {
	case err != nil:
		return err
	case !ok || bundle.RecordID(k.Raw) != id:
		return damaged(name, errors.New("the record to judge again is not kept under its ID"))
	case !k.Refused:
		return nil
	}
	judge(&k)
	return s.writeRecord(ctx, k, !k.Refused)
}

// Readmissible are the records kept refused with a basis whose IDs sort after after, all of them for "", in ID order and
// 1 at a time. A record whose file cannot be believed is left out, since the digest quarantines it.
func (s *Store) Readmissible(ctx context.Context, after string) iter.Seq2[verify.Refusal, error] {
	return func(yield func(verify.Refusal, error) bool) {
		lo, from := recordID{}, after != ""
		if from {
			var ok bool
			if lo, ok = parseID(after + recordSuffix); !ok {
				yield(verify.Refusal{}, fmt.Errorf("state: %s is no record ID to go on after", canon.Quote([]byte(after))))
				return
			}
		}
		for {
			ids, err := s.window(ctx, lo, from)
			if err != nil {
				yield(verify.Refusal{}, err)
				return
			}
			for _, id := range ids {
				name := id.String()
				k, err := s.kept(ctx, name)
				switch {
				case errors.Is(err, ErrDamaged), err == nil && k.Scope == "":
					continue
				case err != nil:
					yield(verify.Refusal{}, err)
					return
				}
				if !yield(verify.Refusal{ID: name, Kept: k}, nil) {
					return
				}
			}
			if len(ids) < scopeWindow {
				return
			}
			lo, from = ids[len(ids)-1], true
		}
	}
}

// scopeWindow is how many IDs a walk of [Store.Readmissible] takes from 1 read of every name of records/; a walk holds
// at most 2 windows, 512 KiB.
const scopeWindow = 8192

func (s *Store) window(ctx context.Context, lo recordID, from bool) ([]recordID, error) {
	var ids []recordID
	var hi recordID
	full := false
	err := s.eachRecord(ctx, func(id recordID) {
		if (from && compareIDs(id, lo) <= 0) || (full && compareIDs(id, hi) >= 0) {
			return
		}
		if ids = append(ids, id); len(ids) == 2*scopeWindow {
			slices.SortFunc(ids, compareIDs)
			ids, hi, full = ids[:scopeWindow], ids[scopeWindow-1], true
		}
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ids, compareIDs)
	return ids[:min(len(ids), scopeWindow)], nil
}

// Record is the kept record id, with the signatures that it arrived with, for a readmission that judges it again. A copy
// whose file is damaged has no signatures and a Load that fails.
func (s *Store) Record(ctx context.Context, id string) (verify.Held, error) {
	k, err := s.kept(ctx, id)
	if errors.Is(err, ErrDamaged) {
		return verify.Held{Stored: bundle.Stored{ID: id, Load: func() ([]byte, error) { return nil, err }}}, nil
	}
	if err != nil {
		return verify.Held{}, err
	}
	return verify.Held{Stored: storedOf(id, k), Sigs: k.Sigs}, nil
}

// writeRecord writes k, after the unrendered marker when render is set.
func (s *Store) writeRecord(ctx context.Context, k verify.Kept, render bool) error {
	id, b, err := verify.EncodeKept(k)
	if err != nil {
		return err
	}
	if render {
		if err := s.MarkUnrendered(ctx); err != nil {
			return err
		}
	}
	if err := s.run.Mkdir(filepath.Join(s.dir, recordsDir), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("state: %s: %w", recordsDir, err)
	}
	return s.put(ctx, path.Join(recordsDir, id+recordSuffix), b, nil)
}

func (s *Store) Unrendered(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("state: %w", err)
	}
	if why := rootowned.Problem(filepath.Join(s.dir, unrenderedName)); why != "" {
		return false, damaged(unrenderedName, errors.New(why))
	}
	return s.exists(unrenderedName)
}

// Rendered removes the unrendered marker. The caller calls it only after a generation that read every kept record went
// live, so a crash before it costs 1 more render.
func (s *Store) Rendered(ctx context.Context) error { return s.remove(ctx, unrenderedName) }

// Records are the host's records in the order of their names, and the directory is read again each time the sequence is
// ranged over. A record that cannot be believed is a [bundle.Stored] that does not load and is quarantined, while a directory
// entry that is no record file ends the walk with [ErrDamaged].
func (s *Store) Records(ctx context.Context) iter.Seq2[bundle.Stored, error] {
	return func(yield func(bundle.Stored, error) bool) {
		ids, err := s.recordIDs(ctx)
		if err != nil {
			yield(bundle.Stored{}, err)
			return
		}
		for _, id := range ids {
			st, err := s.stored(ctx, id.String())
			if !yield(st, err) {
				return
			}
		}
	}
}

// RecordsReadable is nil when records/ lists as a record store. It wraps [ErrDamaged] when the directory can be replaced
// by someone other than root, cannot be read, or holds an entry that is no record file. A record file that does not load
// is a quarantine, not this error.
func (s *Store) RecordsReadable(ctx context.Context) error {
	return s.eachRecord(ctx, func(recordID) {})
}

func (s *Store) RecordPath(id string) string {
	return filepath.Join(s.dir, recordsDir, id+recordSuffix)
}

// recordID is a record's ID as its 32 bytes, so that the list of every ID costs 32 bytes for each record and not the 87
// of a string. Their order is the order of the lower-case hex IDs.
type recordID [sha256.Size]byte

func (id recordID) String() string { return "sha256:" + hex.EncodeToString(id[:]) }

func compareIDs(a, b recordID) int { return bytes.Compare(a[:], b[:]) }

func parseID(name string) (recordID, bool) {
	var id recordID
	s, ok := strings.CutSuffix(name, recordSuffix)
	if !ok || !names.ValidPreviousHash(s) {
		return id, false
	}
	_, err := hex.Decode(id[:], []byte(strings.TrimPrefix(s, "sha256:")))
	return id, err == nil
}

func (s *Store) recordIDs(ctx context.Context) ([]recordID, error) {
	var ids []recordID
	if err := s.eachRecord(ctx, func(id recordID) { ids = append(ids, id) }); err != nil {
		return nil, err
	}
	slices.SortFunc(ids, compareIDs)
	return ids, nil
}

const recordChunk = 1024

// eachRecord calls fn with the ID of each record of records/ in directory order, reading a chunk at a time so that it
// holds no list of the names. A name that starts with "." is left by a write that a crash cut short and is never a
// record, and any other name that is no record file's is [ErrDamaged].
func (s *Store) eachRecord(ctx context.Context, fn func(recordID)) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if why := rootowned.Problem(filepath.Join(s.dir, recordsDir)); why != "" {
		return damaged(recordsDir, errors.New(why))
	}
	f, err := s.fsys.Open(recordsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return damaged(recordsDir, err)
	}
	defer func() { _ = f.Close() }()
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return damaged(recordsDir, errors.New("it cannot be read as a directory"))
	}
	for {
		entries, err := dir.ReadDir(recordChunk)
		for _, e := range entries {
			id, ok := parseID(e.Name())
			switch {
			case ok:
				fn(id)
			case !strings.HasPrefix(e.Name(), "."):
				return damaged(recordsDir, fmt.Errorf("%s is not a record file", canon.Quote([]byte(e.Name()))))
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return damaged(recordsDir, err)
		}
	}
}

// stored is the record id as the walks read it. Its bytes are checked against the ID in the name here, and a copy that is
// not what it was stored as is damage.
func (s *Store) stored(ctx context.Context, id string) (bundle.Stored, error) {
	k, err := s.kept(ctx, id)
	if errors.Is(err, ErrDamaged) {
		return bundle.Stored{ID: id, Load: func() ([]byte, error) { return nil, err }}, nil
	}
	if err != nil {
		return bundle.Stored{}, err
	}
	return storedOf(id, k), nil
}

// kept is the record id as its file holds it. A file that cannot be believed, or whose bytes are not the ID in its name,
// is an error that wraps [ErrDamaged].
func (s *Store) kept(ctx context.Context, id string) (verify.Kept, error) {
	k, ok, err := read(ctx, s, path.Join(recordsDir, id+recordSuffix), verify.DecodeKept)
	switch {
	case err == nil && !ok:
		err = damaged(id, errors.New("the file is gone"))
	case err == nil && bundle.RecordID(k.Raw) != id:
		err = damaged(id, errors.New("the bytes are not the record that the name says"))
	}
	return k, err
}

func storedOf(id string, k verify.Kept) bundle.Stored {
	return bundle.Stored{ID: id, Namespace: k.Namespace, Signers: k.Signers, Refused: k.Refused, Load: func() ([]byte, error) { return k.Raw, nil }}
}
