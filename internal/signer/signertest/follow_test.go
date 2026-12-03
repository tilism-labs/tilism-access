package signertest

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestThePairIsRefusedUnlessThePolicyFollowsTheBaselineOfItsTenant(t *testing.T) {
	t.Parallel()
	b, err := baselineOf(newRecoveryKeys(t).policy)
	if err != nil {
		t.Fatal(err)
	}
	next := func(tenant string) []byte {
		d := b.doc
		d.Tenant, d.Version, d.Previous = tenant, b.doc.Version+1, b.hash
		raw, err := policydoc.Encode(&d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	tests := []struct {
		name, tenant, wantErr string
	}{
		{"the baseline's tenant", recordTenant, ""},
		{"another tenant", "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c", "does not follow this helper's baseline, version 2: its tenant is"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := state(t.TempDir()).pairFollows(b, next(tc.tenant))
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("pairFollows = %v, want an error that says %q", err, tc.wantErr)
			}
		})
	}
}
