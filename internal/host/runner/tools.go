package runner

import "errors"

// Tools answers a platform's `have` question on the host's real tools, and is not safe for concurrent use. An installed
// tool that someone other than root can replace is answered false, with the first such error kept for Err, which
// callers check before running what the platform built.
type Tools struct {
	paths PathFinder
	err   error
}

type PathFinder interface {
	Path(name string) (string, error)
}

func NewTools(paths PathFinder) *Tools { return &Tools{paths: paths} }

func (t *Tools) Have(tool string) bool {
	_, err := t.paths.Path(tool)
	switch {
	case err == nil:
		return true
	case errors.Is(err, ErrNotInstalled):
	case t.err == nil:
		t.err = err
	}
	return false
}

// Err is why a tool could not be used, or nil. It wraps ErrUnsafeTool for a replaceable tool.
func (t *Tools) Err() error { return t.err }
