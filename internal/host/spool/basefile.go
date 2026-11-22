package spool

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// readBaseFile reads name under base, at most max+1 bytes, so that a file over max is for the decoder to refuse. It is
// only for status.json, which root writes in a directory of root's and sync reads only as advice.
func readBaseFile(base, name string, max int) ([]byte, error) {
	f, err := os.Open(filepath.Join(base, name)) //nolint:gosec // G304: base is the spool directory the caller was given
	if err != nil {
		return nil, fmt.Errorf("spool: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("spool: %s: %w", name, err)
	}
	return b, nil
}
