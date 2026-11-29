package bundle

import (
	"slices"
	"testing"
)

func TestRoleKeysAreTheKeysThatRoleSignersCountsForTheRole(t *testing.T) {
	g := revGrants()
	for _, row := range []struct {
		name string
		role string
		want []int
	}{
		{"the owner role is the admin keys", "owner", []int{1, 2}},
		{"the agent role is the read keys", "agent", []int{3}},
		{"the narrowing role is the narrowing key", "narrowing", []int{6}},
		{"a delegation that signs certificates is its keys", "delegated:ci", []int{8, 9}},
		{"a delegation that signs no certificates has none", "delegated:docs", nil},
		{"a delegation that g lacks has none", "delegated:missing", nil},
		{"a role that no namespace names has none", "stranger", nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := RoleKeys(g, row.role)
			var blobs, want []string
			for _, k := range got {
				blobs = append(blobs, blob(k))
			}
			for _, k := range pubs(row.want...) {
				want = append(want, blob(k))
			}
			slices.Sort(want)
			if !slices.Equal(blobs, want) {
				t.Errorf("RoleKeys(%q) has %d keys; want the keys %v", row.role, len(got), row.want)
			}
			if n := RoleSigners(g, row.role, got); n != len(got) {
				t.Errorf("RoleSigners(%q) of its own RoleKeys = %d; want %d", row.role, n, len(got))
			}
		})
	}
	t.Run("a grants document without a narrowing key gives the narrowing role no keys", func(t *testing.T) {
		noNarrowing := g
		noNarrowing.NarrowingKey = ""
		if keys := RoleKeys(noNarrowing, "narrowing"); len(keys) != 0 {
			t.Errorf("RoleKeys without a narrowing key has %d keys; want 0", len(keys))
		}
	})
}
