//go:build unix

package regfile

import (
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// hostFS reads the files under root like os.DirFS, but judges nothing: the caller judges the descriptor.
type hostFS struct {
	base fs.FS
	root string
}

// FS is the host's files under root, as os.DirFS gives them but with an Open that never waits on a pipe or takes a
// terminal, and it follows a link as sshd does. Its flags never carry O_CREAT or a write mode.
func FS(root string) fs.FS { return hostFS{base: os.DirFS(root), root: root} }

func (h hostFS) Open(name string) (fs.File, error) { return h.open(name, 0) }

// OpenNoFollow is Open that fails with ELOOP on a link at the last element.
func (h hostFS) OpenNoFollow(name string) (fs.File, error) { return h.open(name, unix.O_NOFOLLOW) }

func (h hostFS) open(name string, extra int) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	p := filepath.Join(h.root, filepath.FromSlash(name))
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC|extra, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), p), nil
}

func (h hostFS) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(h.base, name) }
func (h hostFS) Lstat(name string) (fs.FileInfo, error)     { return fs.Lstat(h.base, name) }
func (h hostFS) ReadLink(name string) (string, error)       { return fs.ReadLink(h.base, name) }
func (h hostFS) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(h.base, name) }
