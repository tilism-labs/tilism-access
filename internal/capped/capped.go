// Package capped is the bounded output buffer for code that runs a program, so that a chatty child is neither stopped
// nor allowed to fill memory.
package capped

import (
	"slices"
	"strings"
	"sync"
)

// Writer keeps the first limit bytes written to it. Its Write never fails and never writes short, because a failed
// write would stop the child it is attached to.
type Writer struct {
	limit int
	b     []byte
	lost  bool
}

func New(limit int) *Writer { return &Writer{limit: limit} }

func (w *Writer) Write(p []byte) (int, error) {
	room := max(w.limit-len(w.b), 0)
	w.b = append(w.b, p[:min(room, len(p))]...)
	w.lost = w.lost || len(p) > room
	return len(p), nil
}

func (w *Writer) Bytes() []byte { return w.b }

func (w *Writer) Truncated() bool { return w.lost }

// Tail keeps the last limit bytes written to it. Its Write never fails and never writes short, and a Tail is safe for
// concurrent use, because a running child's output is read while it is written.
type Tail struct {
	limit int
	mu    sync.Mutex
	b     []byte
	lost  bool
}

func NewTail(limit int) *Tail { return &Tail{limit: limit} }

// Write trims only once the buffer holds twice the limit, so that a stream of small writes does not copy the buffer each
// time.
func (w *Tail) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, p...)
	w.lost = w.lost || len(w.b) > w.limit
	if len(w.b) > 2*w.limit {
		w.b = append(w.b[:0], w.b[len(w.b)-w.limit:]...)
	}
	return len(p), nil
}

func (w *Tail) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.kept())
}

// String is what was kept, as text. It may begin inside a character, which is replaced.
func (w *Tail) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.ToValidUTF8(string(w.kept()), "�")
}

func (w *Tail) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lost
}

// kept is the last limit bytes of the buffer. The caller holds the lock.
func (w *Tail) kept() []byte { return w.b[max(len(w.b)-w.limit, 0):] }
