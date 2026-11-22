package generation

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// publishedFile names the generation the last swap made live. Its leading dot keeps it from being taken for a generation.
const publishedFile = ".published"

// swap makes the complete generation name live by renaming a new link over current, after recording the name for
// Integrity and pointing previous at the generation it replaces. gen/ is fsynced first, so the name is durable before a
// link names it. Only Publisher swaps, after Install has run the checks.
func (s *Store) swap(name string) error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()

	if !complete(r, name) {
		return fmt.Errorf("%w: %q", ErrNoGeneration, name)
	}
	live, err := linked(r, liveLink)
	if err != nil && !errors.Is(err, ErrBrokenLink) {
		return err
	}
	if live == name {
		return nil
	}
	if err := syncDir(r, genDir); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := s.record(r, name); err != nil {
		return err
	}
	if live != "" {
		if err := s.setLink(r, prevLink, live); err != nil {
			return err
		}
	}
	if err := s.setLink(r, liveLink, name); err != nil {
		return err
	}
	return s.at("after-swap")
}

func (s *Store) record(r *os.Root, name string) error {
	tmp, final := path.Join(genDir, publishedFile+tempSuffix), path.Join(genDir, publishedFile)
	if err := r.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("generation: %w", err)
	}
	if err := writeFile(r, tmp, File{Data: []byte(name + "\n"), Mode: 0o644}); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := s.at("record-staged"); err != nil {
		return err
	}
	if err := r.Rename(tmp, final); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, genDir); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}

// published is the name that the last swap recorded, "" when none did, and an error when the record is not a regular file.
func published(r *os.Root) (string, error) {
	b, err := readRegular(r, path.Join(genDir, publishedFile), maxName+1)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSuffix(string(b), "\n"), err
}

// setLink renames a temporary link over link, so a reader never sees no link, and fsyncs each step before the next, so
// the rename is never durable without the link it moves.
func (s *Store) setLink(r *os.Root, link, name string) error {
	tmp := tempLink(link)
	if err := r.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("generation: %w", err)
	}
	if err := r.Symlink(path.Join(genDir, name), tmp); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, "."); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := s.at(link + "-staged"); err != nil {
		return err
	}
	if err := r.Rename(tmp, link); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, "."); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return nil
}

func tempLink(link string) string { return "." + link + tempSuffix }
