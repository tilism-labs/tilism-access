package rootowned

import (
	"strings"
	"testing"
)

func TestFstypeProblemAllowsOnlyListedLocalTypes(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  string
		want string
	}{
		{"ufs", "ufs", ""},
		{"zfs", "zfs", ""},
		{"tmpfs", "tmpfs", ""},
		{"fusefs", "fusefs", "fusefs"},
		{"nfs", "nfs", "nfs"},
		{"smbfs", "smbfs", "smbfs"},
		{"an empty name", "", `""`},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := fstypeProblem(c.typ)
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Fatalf("fstypeProblem(%q) = %q, want %q", c.typ, got, c.want)
			}
		})
	}
}
