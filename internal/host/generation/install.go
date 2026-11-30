package generation

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// Install writes files as the generation gen/<name> without making it live: it fsyncs them in gen/<name>.staging, runs
// check on that directory's absolute path, writes revoked as [render.RevokedFile] and the manifest, and only then renames
// the directory and fsyncs gen/. So the set goes live with the same render's KRL or not at all, and a generation that
// fails check is never named. A nil check is ErrNoCheck.
func (s *Store) Install(name string, rendered Rendered, revoked iter.Seq[bundle.Thing], files Files, check func(dir string) error) error {
	if check == nil {
		return ErrNoCheck
	}
	if err := ValidName(name); err != nil {
		return err
	}
	if err := validFiles(files); err != nil {
		return err
	}
	r, err := s.open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()

	final := path.Join(genDir, name)
	stage := final + stagingSuffix
	if _, err := r.Lstat(final); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("generation: %w", err)
	}
	if err := r.RemoveAll(stage); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := s.stage(r, stage, files); err != nil {
		return err
	}
	if err := check(filepath.Join(s.dir, stage)); err != nil {
		// Each run of a host whose configuration fails the check makes a new name, so a stage left here would pile up.
		return errors.Join(fmt.Errorf("generation: %s fails its check: %w", name, err), r.RemoveAll(stage))
	}
	// Only root reads the set, and the manifest's digest of it is what a reader holds it to.
	if err := writeStream(r, path.Join(stage, render.RevokedFile), 0o600, func(w io.Writer) error { return render.WriteRevoked(w, revoked) }); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := writeManifest(r, stage, rendered); err != nil {
		return err
	}
	if err := s.at("before-rename"); err != nil {
		return err
	}
	if err := r.Rename(stage, final); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	if err := syncDir(r, genDir); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	return s.at("after-rename")
}

// validFiles refuses a path that is not a clean relative one and a mode that is more than permission bits or lets group
// or others write.
func validFiles(files Files) error {
	if len(files) == 0 {
		return fmt.Errorf("%w: a generation holds at least 1 file", ErrBadFile)
	}
	for p, f := range files {
		if p == "." || p == manifestFile || p == render.RevokedFile || !fs.ValidPath(p) {
			return fmt.Errorf("%w: path %q", ErrBadFile, p)
		}
		if f.Mode != f.Mode.Perm() || f.Mode&0o022 != 0 {
			return fmt.Errorf("%w: %q has mode %v", ErrBadFile, p, f.Mode)
		}
	}
	return nil
}

// stage writes every directory and file under stage and fsyncs them, children before the directories that hold them.
func (s *Store) stage(r *os.Root, stage string, files Files) error {
	dirs := directories(files)
	for _, d := range dirs {
		dir := path.Join(stage, d)
		if err := r.Mkdir(dir, dirMode); err != nil {
			return fmt.Errorf("generation: %w", err)
		}
		if err := r.Chmod(dir, dirMode); err != nil {
			return fmt.Errorf("generation: %w", err)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		if err := writeFile(r, path.Join(stage, p), files[p]); err != nil {
			return fmt.Errorf("generation: %w", err)
		}
		if err := s.at("file-written"); err != nil {
			return err
		}
	}
	for _, d := range slices.Backward(dirs) {
		if err := syncDir(r, path.Join(stage, d)); err != nil {
			return fmt.Errorf("generation: %w", err)
		}
	}
	return nil
}

// directories is "." and every directory that holds a file, parents before children.
func directories(files Files) []string {
	set := map[string]bool{}
	for p := range files {
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			set[d] = true
		}
	}
	return append([]string{"."}, slices.Sorted(maps.Keys(set))...)
}

func writeFile(r *os.Root, name string, f File) error {
	return writeStream(r, name, f.Mode, func(w io.Writer) error {
		_, err := w.Write(f.Data)
		return err
	})
}

// writeStream creates name, which must not exist, at 0600 and gives it mode only after the write, as runner.Host does
// for a file it replaces.
func writeStream(r *os.Root, name string, mode fs.FileMode, write func(io.Writer) error) error {
	h, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(h)
	if err == nil {
		err = h.Chmod(mode)
	}
	if err == nil {
		err = h.Sync()
	}
	if cerr := h.Close(); err == nil {
		err = cerr
	}
	return err
}
