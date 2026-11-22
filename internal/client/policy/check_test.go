package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCheckFileHoldsTheCapToTheBytesAfterIt(t *testing.T) {
	header := "hosts: {}\n#"
	over := header + strings.Repeat("x", MaxFileBytes+1-len(header))
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(over), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := CheckFile(path, Sources{}, nil, Dismissals{})
	if want := []string{"policy.yaml:1: the file is over 1 MiB. Delete the servers, grants and agents you no longer use"}; err != nil || !slices.Equal(strs(found), want) {
		t.Errorf("findings %v, error %v, want %v", strs(found), err, want)
	}
	if _, err := CheckFile(filepath.Join(t.TempDir(), "missing.yaml"), Sources{}, nil, Dismissals{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error %v, want one that wraps fs.ErrNotExist", err)
	}
}
