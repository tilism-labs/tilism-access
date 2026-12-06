package policydoc

import (
	"errors"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

func TestVendorBreachesListsEachGrantOnceInTheOrderOfTheGrants(t *testing.T) {
	t.Parallel()
	d := baseDoc()
	d.Grants = NewList(
		Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: NewList("/usr/bin/id")},
		Grant{Who: "agent-m", As: "logs", On: "s1", TTL: 1800},
		Grant{Who: "agent-m", As: "deploy", On: "s1"},
		Grant{Who: "agent-m", As: "logs", On: "s1", TTL: MaxVendorRoutineTTL + 1},
		Grant{Who: "agent-n", As: "deploy", On: "s1", TTL: MaxVendorRoutineTTL + 1},
		Grant{Who: "owner", As: "deploy", On: "*"},
	)
	tests := []struct {
		name    string
		namesCA bool
		want    []string
	}{
		{"a document that names its routine CA", true, []string{"grants[0].envelope", "grants[2].as", "grants[3].ttl_s", "grants[4].ttl_s"}},
		{"a document that names none", false, []string{"grants[0].envelope", "grants[2].as", "grants[4].as"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, breach := range d.VendorBreaches(tc.namesCA) {
				var field *canon.FieldError
				if !errors.As(breach, &field) || !errors.Is(breach, ErrInvalid) {
					t.Fatalf("breach %v is no ErrInvalid at a field", breach)
				}
				got = append(got, field.Path)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("breaches at %v, want %v", got, tc.want)
			}
		})
	}
}
