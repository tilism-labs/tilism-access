package tty

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/tty/ttytest"
)

func TestTerminalAtIsTrueOnlyForAFileThatIsATerminal(t *testing.T) {
	_, slave := ttytest.Open(t)
	regular := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"a path that is missing", filepath.Join(t.TempDir(), "none"), false},
		{"a regular file", regular, false},
		{"/dev/null", os.DevNull, false},
		{"a pseudo-terminal", slave.Name(), true},
	}
	for _, tc := range tests {
		if got := terminalAt(tc.path); got != tc.want {
			t.Errorf("terminalAt(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
