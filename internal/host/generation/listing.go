package generation

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/capped"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

// listing checks that `ssh-keygen -Q -l` prints each certificate ID of the render under its CA's fingerprint, which is the
// only way to see an ID that the build dropped, since a certificate cannot be probed with -Q.
func (c *checker) listing(ctx context.Context, krl string) error {
	if len(c.out.KRL.Listed) == 0 {
		return nil
	}
	seen, stderr := newListingReader(c.out.KRL.Listed), capped.New(maxListingErrors)
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	err := c.run.Run(runner.Cmd{Ctx: ctx, Name: "ssh-keygen", Args: []string{"-Q", "-l", "-f", krl}, Stdout: seen, Stderr: stderr})
	if err != nil {
		return failure(ErrKRL, "list the list", stderr.Bytes(), err)
	}
	seen.finish()
	if want, lacking := seen.missing(c.out.KRL.Listed); lacking {
		return fmt.Errorf("%w: the listing of the list lacks %s under the CA %s", ErrKRL, canon.Quote([]byte(want.Line)), want.CA)
	}
	return nil
}

type listingReader struct {
	want map[render.KRLListed]struct{}
	ca   string
	line []byte
	long bool
}

func newListingReader(wanted []render.KRLListed) *listingReader {
	w := &listingReader{want: make(map[render.KRLListed]struct{}, len(wanted))}
	for _, l := range wanted {
		w.want[l] = struct{}{}
	}
	return w
}

// Write takes the listing in chunks of any size. It never fails and never writes short, since an error would stop ssh-keygen
// and leave the check with a listing that it took for a whole one.
func (w *listingReader) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		head, tail, found := bytes.Cut(p, []byte("\n"))
		w.add(head)
		if found {
			w.end()
		}
		p = tail
	}
	return n, nil
}

func (w *listingReader) add(part []byte) {
	switch {
	case w.long:
	case len(w.line)+len(part) > maxListingLine:
		w.line, w.long = w.line[:0], true
	default:
		w.line = append(w.line, part...)
	}
}

// end takes the line read as a whole. A line that was too long ends the section, so nothing after it is credited to a CA
// that the check cannot name.
func (w *listingReader) end() {
	line := string(w.line)
	switch {
	case w.long, line == "":
		w.ca = ""
	case strings.HasPrefix(line, "# CA key "):
		f := strings.Fields(line)
		w.ca = f[len(f)-1]
	case w.ca != "":
		delete(w.want, render.KRLListed{CA: w.ca, Line: line})
	}
	w.line, w.long = w.line[:0], false
}

func (w *listingReader) finish() {
	if len(w.line) > 0 || w.long {
		w.end()
	}
}

func (w *listingReader) missing(wanted []render.KRLListed) (render.KRLListed, bool) {
	for _, l := range wanted {
		if _, ok := w.want[l]; ok {
			return l, true
		}
	}
	return render.KRLListed{}, false
}
