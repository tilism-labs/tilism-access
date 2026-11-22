// Package generation keeps what sshd reads (the rendered authorized-keys files, the KRL and the drop-in) as one directory
// per generation and a symlink that names the live one, so that a bundle goes live whole or not at all. A revert never
// swaps back to the previous generation, whose KRL lacks every revocation applied since.
package generation

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/generation/internal/seam"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

const (
	genDir   = "gen"
	liveLink = "current"
	prevLink = "previous"

	stagingSuffix = ".staging"
	discardSuffix = ".gc"
	tempSuffix    = ".tmp"

	// dirMode is every directory's mode. sshd reads a user's authorized-keys file as that user, so the tree must be
	// traversable whatever root's umask.
	dirMode = 0o755
	maxName = 128
)

var (
	ErrUnsafe       = errors.New("generation: the tree can be replaced by someone other than root")
	ErrBadName      = errors.New("generation: not a generation name")
	ErrBadFile      = errors.New("generation: not a file a generation may hold")
	ErrExists       = errors.New("generation: a generation of that name exists")
	ErrNoGeneration = errors.New("generation: no complete generation of that name")
	// ErrBrokenLink means a link names something other than a complete generation. Recover reports it for current, and
	// removes a broken previous without reporting.
	ErrBrokenLink = errors.New("generation: a link does not name a complete generation")
	ErrBadDir     = errors.New("generation: the directory is not an absolute, clean path")
	// ErrNoCheck is an Install with no check, which would name a generation that nothing judged.
	ErrNoCheck = errors.New("generation: a generation is installed with a check")
)

type File struct {
	Data []byte
	Mode os.FileMode
}

type Files map[string]File

type Store struct {
	dir   string
	crash func(point string) error
}

// New is the Store for dir, which must be an absolute path equal to its own filepath.Clean, because rootowned judges a
// path only in that form. Anything else is ErrBadDir.
func New(dir string) (*Store, error) {
	if why := rootowned.Unclean(dir); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrBadDir, why)
	}
	return &Store{dir: dir}, nil
}

func init() {
	seam.SetCrash = func(s any, crash func(string) error) {
		if st, ok := s.(*Store); ok {
			st.crash = crash
		}
	}
}

func (s *Store) at(point string) error {
	if s.crash == nil {
		return nil
	}
	return s.crash(point)
}

// openRoot checks that dir and gen/ can be replaced by root alone and returns a root confined to dir, so no name below
// it can reach out through a link; the caller closes it. gen/ is checked on its own because an owner who is not root
// can replace gen/<live>, whoever owns dir.
func (s *Store) openRoot() (*os.Root, error) {
	if why := rootowned.Problem(filepath.Join(s.dir, genDir)); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnsafe, why)
	}
	r, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	return r, nil
}

func (s *Store) open() (*os.Root, error) {
	r, err := s.openRoot()
	if err != nil {
		return nil, err
	}
	if err := r.Mkdir(genDir, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		_ = r.Close()
		return nil, fmt.Errorf("generation: %w", err)
	}
	if err := r.Chmod(genDir, dirMode); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("generation: %w", err)
	}
	return r, nil
}

// Live is the name of the live generation, "" when there is none yet, and ErrBrokenLink when the link names something
// that is not a complete generation.
func (s *Store) Live() (string, error) { return s.read(liveLink) }

// Previous is the generation the last swap replaced, "" when there is none, and ErrBrokenLink when the link names
// something that is not a complete generation. It is for a person looking at a host and never for a revert, since its
// KRL lacks the revocations applied since.
func (s *Store) Previous() (string, error) { return s.read(prevLink) }

func (s *Store) read(link string) (string, error) {
	r, err := s.openRoot()
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	return linked(r, link)
}

func linked(r *os.Root, link string) (string, error) {
	target, err := r.Readlink(link)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrBrokenLink, link, err)
	}
	name, ok := strings.CutPrefix(target, genDir+"/")
	if !ok || !complete(r, name) {
		return "", fmt.Errorf("%w: %s names %q", ErrBrokenLink, link, target)
	}
	return name, nil
}

func complete(r *os.Root, name string) bool {
	if ValidName(name) != nil {
		return false
	}
	fi, err := r.Lstat(path.Join(genDir, name))
	if err != nil {
		return false
	}
	return fi.IsDir()
}

func leftover(name string) bool {
	return strings.HasSuffix(name, stagingSuffix) || strings.HasSuffix(name, discardSuffix)
}

// ValidName is nil for a name that Install takes, and ErrBadName for any other: 1 to 128 of [A-Za-z0-9._-], with no
// leading dot and no suffix of a leftover.
func ValidName(name string) error {
	ok := name != "" && len(name) <= maxName && name[0] != '.' && !leftover(name)
	for _, c := range name {
		ok = ok && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_')
	}
	if !ok {
		return fmt.Errorf("%w: %q", ErrBadName, name)
	}
	return nil
}

// withKeyFiles writes each of keys to its own file in a directory inside stage, since ssh-keygen -Q reads only the first
// key of a file, gives use the paths in the order of keys, and removes the directory. The files are not synced: a crash
// leaves a directory that the next Install of the name removes.
func (s *Store) withKeyFiles(stage string, keys [][]byte, use func(paths []string) error) (err error) {
	rel, err := filepath.Rel(s.dir, stage)
	if err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	r, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	scratch := path.Join(filepath.ToSlash(rel), keyFilesDir)
	if err := r.Mkdir(scratch, 0o700); err != nil {
		return fmt.Errorf("generation: %w", err)
	}
	defer func() {
		if rerr := r.RemoveAll(scratch); rerr != nil {
			err = errors.Join(err, fmt.Errorf("generation: %w", rerr))
		}
	}()
	paths := make([]string, len(keys))
	for i, k := range keys {
		name := path.Join(scratch, strconv.Itoa(i))
		if err := writeScratch(r, name, k); err != nil {
			return fmt.Errorf("generation: %w", err)
		}
		paths[i] = filepath.Join(s.dir, filepath.FromSlash(name))
	}
	return use(paths)
}

func writeScratch(r *os.Root, name string, data []byte) error {
	h, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(data)
	if cerr := h.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncDir(r *os.Root, name string) error {
	d, err := r.Open(name)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
