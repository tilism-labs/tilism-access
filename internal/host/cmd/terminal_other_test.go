//go:build unix && !linux

package cmd

import (
	"os"
	"testing"
)

func testTerminal(t *testing.T) *os.File {
	t.Helper()
	t.Skip("ttytest makes a pseudo-terminal on Linux only")
	return nil
}
