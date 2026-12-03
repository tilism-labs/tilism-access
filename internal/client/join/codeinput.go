package join

import (
	"bufio"
	"bytes"
	"errors"
	"io"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// maxCodeLine is the most bytes of a typed line that are kept. A longer line is a typo, since the code is 8 characters, or
// 9 with its hyphen.
const maxCodeLine = 64

// maxScanInput is 1 past [agentdoc.MaxPayload], so that a payload over the cap is refused and never cut down to one that fits.
const maxScanInput = agentdoc.MaxPayload + 1

// ReadScanInput reads the bytes that the app's camera read and keeps at most [maxScanInput] of them. It drops nothing, a line
// ending included, because the reader normalizes nothing. Input with no byte is [ErrNoScan], and no error holds a byte of
// what was read.
func ReadScanInput(r io.Reader) ([]byte, error) {
	scan, err := io.ReadAll(io.LimitReader(r, maxScanInput))
	switch {
	case err != nil:
		clear(scan)
		return nil, errors.New("the scan could not be read, so nothing was approved")
	case len(scan) == 0:
		return nil, ErrNoScan
	}
	return scan, nil
}

var ErrNoScan = errors.New("no scan was given, so nothing was approved")

// ErrNoCode is input that ends before any text. It holds no byte of the input.
var ErrNoCode = errors.New("no pairing code was typed, so nothing was approved")

// ReadCodeInput reads the 1 line that the owner typed as a pairing code, without its LF or CRLF, and keeps at most
// [maxCodeLine] bytes. A longer line is read to its end and returned empty, so its rest is never read as the next answer. No
// error holds a byte of what was read, because the line may be a code.
func ReadCodeInput(r io.Reader) ([]byte, error) {
	in, ok := r.(io.ByteReader)
	if !ok {
		in = bufio.NewReader(r)
	}
	var line []byte
	read, long := 0, false
	for {
		b, err := in.ReadByte()
		if err != nil {
			if read == 0 {
				return nil, ErrNoCode
			}
			break
		}
		read++
		if b == '\n' {
			break
		}
		if len(line) == maxCodeLine {
			long = true
			continue
		}
		line = append(line, b)
	}
	if long {
		return nil, nil
	}
	return bytes.TrimSuffix(line, []byte{'\r'}), nil
}
