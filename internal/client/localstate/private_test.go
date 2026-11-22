package localstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateFaultsJudgeKindOwnerAndMode(t *testing.T) {
	file := func(mode os.FileMode) string {
		p := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	directory := func(mode os.FileMode) string {
		p := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	me := os.Geteuid()
	for _, tc := range []struct {
		name  string
		path  string
		fault func(os.FileInfo, int) string
		uid   int
		want  string
	}{
		{"a file at 0600", file(0o600), PrivateFileFault, me, ""},
		{"a file at 0400", file(0o400), PrivateFileFault, me, ""},
		{"a file the group may read", file(0o640), PrivateFileFault, me, "group or others"},
		{"a file of another user", file(0o600), PrivateFileFault, me + 1, "owned by uid"},
		{"a directory for a file", directory(0o700), PrivateFileFault, me, "not a regular file"},
		{"a directory at 0700", directory(0o700), PrivateDirFault, me, ""},
		{"a directory others may read", directory(0o705), PrivateDirFault, me, "group or others"},
		{"a directory of another user", directory(0o700), PrivateDirFault, me + 1, "owned by uid"},
		{"a file for a directory", file(0o600), PrivateDirFault, me, "not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fi, err := os.Stat(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if got := tc.fault(fi, tc.uid); !strings.Contains(got, tc.want) || (tc.want == "") != (got == "") {
				t.Fatalf("fault = %q, want %q", got, tc.want)
			}
		})
	}
}
