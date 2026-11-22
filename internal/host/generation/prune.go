package generation

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
)

const keepNewest = 3

// Recover is what every apply run does first, under the state lock: it removes the leftovers of Install and Prune and the
// generations beyond the ones Prune keeps, and returns the live generation, "" when there is none. It returns ErrBrokenLink
// when current names no complete generation, and the caller then renders the generation again and publishes it. Recover is
// safe to run again after a crash of its own.
func (s *Store) Recover() (string, error) {
	r, err := s.open()
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	for _, tmp := range []string{tempLink(liveLink), tempLink(prevLink), path.Join(genDir, publishedFile+tempSuffix)} {
		if err := r.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("generation: %w", err)
		}
	}
	if err := prune(r); err != nil {
		return "", err
	}
	return linked(r, liveLink)
}

// Prune removes the leftovers, then every complete generation except the live one, the previous one and the newest
// keepNewest. A generation is renamed to .gc before it is deleted, so a half-deleted one is never taken for a complete
// one. While current is broken Prune removes only the leftovers.
func (s *Store) Prune() error {
	r, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return prune(r)
}

func prune(r *os.Root) error {
	entries, err := listGens(r)
	if err != nil {
		return err
	}
	var gens []fs.FileInfo
	var errs []error
	for _, e := range entries {
		n := e.Name()
		if leftover(n) {
			errs = append(errs, r.RemoveAll(path.Join(genDir, n)))
		} else if fi, err := e.Info(); err == nil && complete(r, n) {
			gens = append(gens, fi)
		}
	}
	if _, err := linked(r, prevLink); errors.Is(err, ErrBrokenLink) {
		errs = append(errs, r.Remove(prevLink))
	}
	keep, err := pinned(r)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	sort.Slice(gens, func(i, j int) bool {
		if !gens[i].ModTime().Equal(gens[j].ModTime()) {
			return gens[i].ModTime().After(gens[j].ModTime())
		}
		return gens[i].Name() < gens[j].Name()
	})
	for i, g := range gens {
		if i < keepNewest || keep[g.Name()] {
			continue
		}
		doomed := path.Join(genDir, g.Name()+discardSuffix)
		if err := r.Rename(path.Join(genDir, g.Name()), doomed); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, syncDir(r, genDir), r.RemoveAll(doomed))
	}
	return errors.Join(errs...)
}

func pinned(r *os.Root) (map[string]bool, error) {
	keep := map[string]bool{}
	for _, l := range []string{liveLink, prevLink} {
		name, err := linked(r, l)
		if err != nil {
			return nil, err
		}
		keep[name] = true
	}
	return keep, nil
}

func listGens(r *os.Root) ([]fs.DirEntry, error) {
	d, err := r.Open(genDir)
	if err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	defer func() { _ = d.Close() }()
	es, err := d.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	return es, nil
}
