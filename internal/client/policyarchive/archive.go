// Package policyarchive is the owner's follower record with an archive of the policy versions that it verified, which the
// device's check of the activity log reads back. [Store] is the 1 way that the owner's device opens head.json to write it,
// so that no verified version reaches the record without reaching the archive first.
package policyarchive

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const dirName = "policies"

var ErrNoHead = errors.New("policyarchive: the follower's record holds no policy version")

// Store is the follower's record and its archive, and it implements [policydoc.Store]. Its Save writes the document to the
// archive before the record, so that a crash between the 2 never leaves a record that is ahead of the archive.
type Store struct {
	*followerstore.Store
	dir   string
	state string
}

var _ policydoc.Store = (*Store)(nil)

func New(owner string) *Store {
	return &Store{
		Store: followerstore.New(filepath.Join(owner, localstate.FollowerFile)),
		dir:   filepath.Join(owner, localstate.AuditDir, dirName),
		state: filepath.Join(owner, localstate.AuditDir, localstate.AuditStateFile),
	}
}

// Save archives next's document, makes the record's compare-and-save ([followerstore.Store.Save]) and then bounds the archive
// ([Store.boundUntilChecked]). A refused save leaves the document in the archive, where it is never read, because no document
// that the record's chain holds names its hash.
func (s *Store) Save(ctx context.Context, held uint64, next policydoc.Saved) error {
	if err := s.Archive(next); err != nil {
		return err
	}
	if err := s.Store.Save(ctx, held, next); err != nil {
		return err
	}
	return s.boundUntilChecked(next.Version)
}

// boundUntilChecked keeps only the version of the record's head while the device has no audit state, because a first check
// reads the newest version alone. Any state file, whatever it holds, ends the bound, so that a state that can't be read is
// never made to lose versions that it needs.
func (s *Store) boundUntilChecked(head uint64) error {
	switch _, err := os.Lstat(s.state); {
	case err == nil:
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("policyarchive: %w", err)
	}
	return s.Prune(head)
}

// Archive writes the document of a record that holds a head. A caller that verified versions and keeps only the newest in
// the record must archive each of them.
func (s *Store) Archive(saved policydoc.Saved) error {
	if saved.Version == 0 || len(saved.Signed.Doc) == 0 {
		return errors.New("policyarchive: a record without a head has no document to archive")
	}
	if len(saved.Signed.Doc) > policydoc.MaxDocument {
		return fmt.Errorf("policyarchive: the document of version %d is over %d bytes", saved.Version, policydoc.MaxDocument)
	}
	return localstate.WriteFile(s.file(saved.Version, sha256.Sum256(saved.Signed.Doc)), saved.Signed.Doc)
}

// Versions are the documents of the versions from `from` to the record's head, oldest first. The walk stops at the first
// version that the archive lacks or holds with other bytes, so the first document may be of a version above `from`.
func (s *Store) Versions(ctx context.Context, from uint64) ([]policydoc.Doc, error) {
	saved, ok, err := s.Load(ctx)
	switch {
	case err != nil:
		return nil, err
	case !ok || saved.Version == 0:
		return nil, ErrNoHead
	}
	draft, err := policydoc.ParseDraft(saved.Signed.Doc)
	if err != nil {
		return nil, fmt.Errorf("policyarchive: the record's head can't be read: %w", err)
	}
	doc := draft.DraftDoc()
	if doc.Version != saved.Version {
		return nil, fmt.Errorf("policyarchive: the record names version %d, and its head is version %d", saved.Version, doc.Version)
	}
	docs := []policydoc.Doc{doc}
	for doc.Version > max(from, 1) {
		below, found, err := s.below(doc)
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}
		docs = append(docs, below)
		doc = below
	}
	slices.Reverse(docs)
	return docs, nil
}

// below is the document of the version under doc, which doc names by its `previous`. A file that is missing, holds other bytes
// than the hash names, or is no document of that version is found false and is never read.
func (s *Store) below(doc policydoc.Doc) (policydoc.Doc, bool, error) {
	want, err := policydoc.ParseHash(doc.Previous)
	if err != nil {
		return policydoc.Doc{}, false, fmt.Errorf("policyarchive: version %d names no previous document: %w", doc.Version, err)
	}
	raw, err := localstate.ReadFile(s.file(doc.Version-1, want), policydoc.MaxDocument)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return policydoc.Doc{}, false, nil
	case errors.Is(err, localstate.ErrTooLarge):
		return policydoc.Doc{}, false, nil
	case err != nil:
		return policydoc.Doc{}, false, fmt.Errorf("policyarchive: %w", err)
	}
	if sha256.Sum256(raw) != want {
		return policydoc.Doc{}, false, nil
	}
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		return policydoc.Doc{}, false, nil //nolint:nilerr // bytes that hash right and are no document are never read, as other bytes are not
	}
	if draft.DraftDoc().Version != doc.Version-1 {
		return policydoc.Doc{}, false, nil
	}
	return draft.DraftDoc(), true, nil
}

// Prune removes the documents of the versions below `below`, which no kept row's scope and no later run reaches.
func (s *Store) Prune(below uint64) error {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("policyarchive: %w", err)
	}
	var errs []error
	for _, e := range entries {
		if version, ok := versionOf(e.Name()); ok && version < below {
			if err := os.Remove(filepath.Join(s.dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("policyarchive: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

// file is the path of the document of version whose bytes hash to sum. The hash is in the name, so that 2 documents of 1
// version, such as a fork that the record refused, never replace each other.
func (s *Store) file(version uint64, sum [sha256.Size]byte) string {
	return filepath.Join(s.dir, fmt.Sprintf("%d-%x", version, sum))
}

func versionOf(name string) (uint64, bool) {
	digits, hash, ok := strings.Cut(name, "-")
	if !ok || len(hash) != 2*sha256.Size {
		return 0, false
	}
	version, err := strconv.ParseUint(digits, 10, 64)
	return version, err == nil
}
