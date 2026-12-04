package join

import (
	"errors"
	"io"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// maxScanInput is the most bytes of a scan that are read: 1 past [agentdoc.MaxPayload], so that a payload over the cap is
// refused and never cut down to one that fits.
const maxScanInput = agentdoc.MaxPayload + 1

// ReadScanInput reads the bytes that the app's camera read and keeps at most [maxScanInput] of them. It drops nothing, a line
// ending included, because a payload followed by a line ending must be refused. Input with no byte is [ErrNoScan], and no
// error holds a byte of what was read.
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
