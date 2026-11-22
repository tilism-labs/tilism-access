package canon

import "testing"

func TestShellWordLeavesNoByteForTheShellToRead(t *testing.T) {
	tests := []struct{ in, want string }{
		{"deploy@web1.example", "deploy@web1.example"},
		{"SHA256:ab+c/d=", "SHA256:ab+c/d="},
		{"/srv/my release", "'/srv/my release'"},
		{"$(rm -rf x);`id`", "'$(rm -rf x);`id`'"},
		{"it's", `'it'\''s'`},
		{"", "''"},
	}
	for _, tc := range tests {
		if got := ShellWord(tc.in); got != tc.want {
			t.Errorf("ShellWord(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}
