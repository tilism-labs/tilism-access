package keys

import (
	"slices"
	"strings"
	"testing"
)

func TestHoldAgentKeyStartsNoHolderForAFileItMayNotUse(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, r *loginRig, path string)
		wantErr string
	}{
		{name: "a missing key file is not made", setup: func(*testing.T, *loginRig, string) {}, wantErr: "can't be opened"},
		{
			name: "a key file of another key than the record's", wantErr: "not the key that the agent's record names",
			setup: func(t *testing.T, r *loginRig, path string) {
				priv, _ := newLoginKeyPair(t)
				writeFile(t, path, string(sealedKeyFile(t, r.store, priv)))
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newLoginRig(t, tierSecretService)
			path := r.path("agent-key.sealed")
			tc.setup(t, r, path)
			_, recorded := newLoginKeyPair(t)
			before := r.files(t)

			got, err := r.admin.HoldAgentKey(t.Context(), r.sock, path, r.store, recorded, true)

			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("HoldAgentKey = %s, %v, want an error saying %q", keyName(got), err, tc.wantErr)
			}
			if after := r.files(t); !slices.Equal(before, after) {
				t.Errorf("the refusal changed the directory: %v, was %v", after, before)
			}
			if r.started != 0 {
				t.Errorf("HoldAgentKey started %d holders, want 0", r.started)
			}
		})
	}
}
