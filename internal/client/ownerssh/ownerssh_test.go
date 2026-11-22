package ownerssh_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
	"github.com/tilism-labs/tilism-access/internal/client/scan/scantest"
)

func TestOptionsTurnGSSAPIKeyExchangeOffOnlyWhereSSHHasIt(t *testing.T) {
	tests := []struct {
		name     string
		probe    string
		wantTurn bool
	}{
		{"a build that lists the option", `printf 'user u\ngssapikeyexchange no\n'`, true},
		{"a build that does not list it", `printf 'user u\nbatchmode no\n'`, false},
		{"a probe that fails", `exit 1`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			saved := scantest.FakeSSHAnswering(t, tt.probe, ":")
			opts := ownerssh.Options(t.Context(), os.Environ())
			hasLine := slices.Contains(opts, "GSSAPIKeyExchange=no")
			if hasLine != tt.wantTurn {
				t.Errorf("Options = %q, want GSSAPIKeyExchange=no there: %v", opts, tt.wantTurn)
			}
			if slices.ContainsFunc(opts, func(o string) bool { return strings.HasPrefix(o, "IgnoreUnknown") }) {
				t.Errorf("Options = %q, which replaces the owner's own IgnoreUnknown", opts)
			}
			if got, want := saved("probe"), "-F\n/dev/null\n-G\nlocalhost\n"; got != want {
				t.Errorf("the probe ran ssh with %q, want %q", got, want)
			}
		})
	}
}
