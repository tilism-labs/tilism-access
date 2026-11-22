// Package regfile reads a file that must be a regular one without waiting on one that is not. A path judged before it
// is opened can be swapped for a pipe, so the open comes first, with flags that never wait, and the descriptor that was
// opened is judged.
package regfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

type noFollower interface {
	OpenNoFollow(name string) (fs.File, error)
}

// OpenNoFollow opens name in fsys with the flags of [FS] and without following a link at the last element, which is an
// error (ELOOP). An fsys other than [FS] is refused with [ErrNoFollow], so that a file system which would follow the
// link is never used.
func OpenNoFollow(fsys fs.FS, name string) (fs.File, error) {
	nf, ok := fsys.(noFollower)
	if !ok {
		return nil, ErrNoFollow
	}
	return nf.OpenNoFollow(name)
}

// ErrNoFollow is the refusal of a file system that cannot open without following a link, which is a wiring mistake of
// the host's and never a file's doing.
var ErrNoFollow = errors.New("regfile: the file system cannot open a name without following a link at its end")

// ErrNotRegular is what Read returns for a descriptor that fstat says is not a regular file, so that a caller can tell
// the file's kind from a host failure.
var ErrNotRegular = errors.New("not a regular file")

// Read is at most limit bytes of f, after fstat of f says that it is a regular file, and it closes f. A pipe, a device or a
// directory is an error, and a caller that must refuse a long file asks for 1 byte more than it allows.
func Read(f fs.File, name string, limit int64) ([]byte, error) {
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", canon.Quote([]byte(name)), ErrNotRegular)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}
