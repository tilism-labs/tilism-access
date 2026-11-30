package render

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// RevokedFile is the revoked set of the render that made a generation, which package generation writes beside the manifest and reads back only while a record is quarantined. Its
// first line is its version, {"revoked_set":3}, then 1 thing a line, and a file of any other version does not read.
const RevokedFile = "revoked.json"

const revokedVersion = 3

type revokedHeader struct {
	Version uint64 `bundle:"revoked_set"`
}

// maxRevokedLine is the longest line of [RevokedFile], newline included: 1 thing, whose ID is at most
// [bundle.MaxString] as written, with its digests and its other fields. It is also the reader's buffer.
const maxRevokedLine = bundle.MaxString + 512

var revokedLimits = canon.Limits{MaxBytes: maxRevokedLine, MaxDepth: 1, MaxKey: len("revoked_set"), MaxString: bundle.MaxString, MaxEntries: 9,
	MaxValues: 10, MaxHeld: 4 * maxRevokedLine}

// WriteRevoked writes things to w as [RevokedFile], its header and then 1 line each. The error is w's, or a thing that
// does not encode.
func WriteRevoked(w io.Writer, things iter.Seq[bundle.Thing]) error {
	b := bufio.NewWriterSize(w, maxRevokedLine)
	write := func(v any) error {
		line, err := canon.Encode(v)
		if err != nil {
			return fmt.Errorf("render: the revoked set: %w", err)
		}
		_, err = b.Write(append(line, '\n'))
		return err
	}
	if err := write(&revokedHeader{revokedVersion}); err != nil {
		return err
	}
	for th := range things {
		line := th.Line()
		if err := write(&line); err != nil {
			return err
		}
	}
	return b.Flush()
}

// ReadRevoked reads [RevokedFile] from r 1 line at a time and checks its SHA-256 against digest, in hex, at the end. It
// gives each thing as it reads it and an error last for a file that is not what was written, so its things are good only
// once it ends with no error. A file with more than [bundle.MaxRevoked] things is such an error, a damaged set and never
// [bundle.ErrRevokedFull].
func ReadRevoked(r io.Reader, digest string) bundle.RevokedSet {
	return readRevoked(r, digest, bundle.MaxRevoked)
}

func readRevoked(r io.Reader, digest string, most int) bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) {
		fail := func(err error) { yield(bundle.Thing{}, fmt.Errorf("render: the revoked set: %w", err)) }
		sum := sha256.New()
		lines := bufio.NewReaderSize(r, maxRevokedLine)
		for n := 0; ; n++ {
			line, err := lines.ReadSlice('\n')
			sum.Write(line)
			switch {
			case err != nil && !errors.Is(err, io.EOF):
				fail(fmt.Errorf("line %d: %w", n+1, err))
				return
			case len(line) == 0:
				if hex.EncodeToString(sum.Sum(nil)) != digest {
					fail(errors.New("it is not the file that was installed"))
				} else if n == 0 {
					fail(errors.New("it has no version line"))
				}
				return
			case n == 0:
				if err := readHeader(line); err != nil {
					fail(err)
					return
				}
				continue
			case n > most:
				fail(fmt.Errorf("it holds more than the %d things that a stored set may", most))
				return
			}
			th, err := thingOf(line)
			if err != nil {
				fail(fmt.Errorf("line %d: %w", n+1, err))
				return
			}
			if !yield(th, nil) {
				return
			}
		}
	}
}

func readHeader(line []byte) error {
	var h revokedHeader
	if _, err := canon.Decode(trimNewline(line), revokedLimits, &h); err != nil || h.Version != revokedVersion {
		return fmt.Errorf("it is not version %d of the file, which this build reads alone", revokedVersion)
	}
	return nil
}

// thingOf is the thing of 1 line of [RevokedFile], with or without its newline, which the last line of a file that was cut
// short lacks.
func thingOf(line []byte) (bundle.Thing, error) {
	var l bundle.ThingLine
	if _, err := canon.Decode(trimNewline(line), revokedLimits, &l); err != nil {
		return bundle.Thing{}, err
	}
	return bundle.ThingOf(l)
}

func trimNewline(line []byte) []byte { return bytes.TrimSuffix(line, []byte("\n")) }
