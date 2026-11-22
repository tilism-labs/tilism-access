package sshconfig

import (
	"errors"
	"strings"
	"testing"
)

// The bytes are listed by hand and not taken from the package's own list, so that a byte that drops out of the list
// fails its row.
func TestCheckPathRefusesWhatSSHExpands(t *testing.T) {
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"an ordinary path", "/home/a/.config/tilism/owner/ssh/config", true},
		{"a space", "/home/a b/ssh/config", true},
		{"a byte above ASCII", "/home/é/ssh/config", true},
		{"a relative path", "ssh/config", false},
		{"an empty path", "", false},
		{"a double quote", `/a"b`, false},
		{"a single quote", "/a'b", false},
		{"a backslash", `/a\b`, false},
		{"a percent sign", "/a%hb", false},
		{"a dollar sign", "/a$HOME", false},
		{"a backtick", "/a`b", false},
		{"a star", "/a*", false},
		{"a question mark", "/a?", false},
		{"a bracket", "/a[1]", false},
		{"a newline", "/a\nInclude /etc/x", false},
		{"a tab", "/a\tb", false},
		{"a NUL", "/a\x00b", false},
		{"the last control byte below the space", "/a\x1fb", false},
		{"DEL", "/a\x7fb", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPath(tc.path)
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrUnsafePath)) {
				t.Errorf("CheckPath(%q) = %v, want ok=%v and ErrUnsafePath when refused", tc.path, err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "\n") {
				t.Errorf("the refusal of %q holds a raw newline: %q", tc.path, err)
			}
		})
	}
}
