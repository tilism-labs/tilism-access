package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestVendorFindingsListsEveryGrantThatRule15RefusesAtItsLine(t *testing.T) {
	t.Parallel()
	head := "hosts:\n  web1: {}\nagents:\n  a: {key: " + keyN(t, 20) + "}\nroles:\n  deploy: {account: deploy}\n  ops: {account: ops, sudo: [\"/usr/bin/id -un\"]}\ngrants:\n"
	tests := []struct {
		name      string
		file      string
		lines     []int
		mentions  []string
		wantError error
	}{
		{name: "a routine grant over an hour, a role with sudo and an envelope", file: head +
			"  - {who: a, as: deploy, on: web1, ttl: 2h}\n" +
			"  - {who: a, as: ops, on: web1}\n" +
			"  - {who: a, as: root, on: web1, envelope: true, ttl: 15m, commands: [/usr/bin/id]}\n",
			lines: []int{9, 10, 11}, mentions: []string{"whose certificates last at most 3600", "which reaches root", "an envelope"}},
		{name: "grants that the rule leaves alone", file: head + "  - {who: a, as: deploy, on: web1, ttl: 1h}\n"},
		{name: "a file that does not decode", file: "hosts: [\n", lines: []int{1}, wantError: ErrRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			found, err := VendorFindings([]byte(tc.file))
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("error = %v, want %v", err, tc.wantError)
			}
			var lines []int
			for _, f := range found {
				lines = append(lines, f.Line)
			}
			if !slices.Equal(lines, tc.lines) {
				t.Errorf("findings = %v, want the lines %v", found, tc.lines)
			}
			for i, want := range tc.mentions {
				if !strings.Contains(found[i].Message, want) {
					t.Errorf("finding %d = %q, want it to say %q", i, found[i].Message, want)
				}
			}
		})
	}
}
