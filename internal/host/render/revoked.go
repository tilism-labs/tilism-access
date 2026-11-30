package render

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// RevokedFile is the revoked set of the render that made a generation, which package generation writes beside the manifest
// and reads back only while a record is quarantined. sshd never reads it.
const RevokedFile = "revoked.json"

// maxRevokedLine is the longest line of [RevokedFile], newline included: 1 entry, whose CA, principal and command are
// each at most [bundle.MaxString] as written, and its mark. It is also the reader's buffer.
const maxRevokedLine = 3*bundle.MaxString + 64

var revokedLimits = canon.Limits{MaxBytes: maxRevokedLine, MaxDepth: 2, MaxKey: 9, MaxString: bundle.MaxString, MaxEntries: 7,
	MaxValues: 12, MaxHeld: 4 * maxRevokedLine}

type revokedLine struct {
	Thing  bundle.Target `bundle:"thing"`
	Marked bool          `bundle:"marked,omitempty"`
}

// WriteRevoked writes things to w as [RevokedFile], 1 line each. The error is w's, or a thing that does not encode.
func WriteRevoked(w io.Writer, things iter.Seq[bundle.Thing]) error {
	b := bufio.NewWriterSize(w, maxRevokedLine)
	for th := range things {
		line, err := canon.Encode(&revokedLine{th.Target(), th.Marked()})
		if err != nil {
			return fmt.Errorf("render: the revoked set: %w", err)
		}
		if _, err := b.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return b.Flush()
}

// ReadRevoked reads [RevokedFile] from r 1 line at a time and checks its SHA-256 against digest, in hex, at the end. It
// gives each thing as it reads it and an error last for a file that is not what was written, or that has more than
// [bundle.MaxRevoked] things, so its things are good only once it ends with no error.
func ReadRevoked(r io.Reader, digest string) bundle.RevokedSet {
	return readRevoked(r, digest, bundle.MaxRevoked)
}

func readRevoked(r io.Reader, digest string, most int) bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) {
		fail := func(err error) { yield(bundle.Thing{}, fmt.Errorf("render: the revoked set: %w", err)) }
		sum := sha256.New()
		lines := bufio.NewReaderSize(r, maxRevokedLine)
		var things bundle.ThingReader
		for n := 1; ; n++ {
			line, err := lines.ReadSlice('\n')
			sum.Write(line)
			switch {
			case err != nil && !errors.Is(err, io.EOF):
				fail(fmt.Errorf("line %d: %w", n, err))
				return
			case len(line) == 0:
				if hex.EncodeToString(sum.Sum(nil)) != digest {
					fail(errors.New("it is not the file that was installed"))
				}
				return
			case n > most:
				fail(fmt.Errorf("it holds more than %d things", most))
				return
			}
			th, err := thingOf(&things, line)
			if err != nil {
				fail(fmt.Errorf("line %d: %w", n, err))
				return
			}
			if !yield(th, nil) {
				return
			}
		}
	}
}

// thingOf is the thing of 1 line of [RevokedFile], with or without its newline, which the last line of a file that was
// cut short lacks.
func thingOf(things *bundle.ThingReader, line []byte) (bundle.Thing, error) {
	if n := len(line) - 1; line[n] == '\n' {
		line = line[:n]
	}
	var l revokedLine
	if _, err := canon.Decode(line, revokedLimits, &l); err != nil {
		return bundle.Thing{}, err
	}
	return things.Thing(l.Thing, l.Marked)
}
