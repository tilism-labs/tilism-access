package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	hostKeyA   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBDmsl8dP3iw282VGQGFHbBZJv/fBps5VJSySWHB6+bOva8Q5TI2ex7FaEa/e061FDFTGkZUCHKfiB3fs/3JKE0="
	hostKeyB   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBO0U1qK4DR5AU8bKKflWrpMMsbbt/1IvS8+WewHWwJgShLeAn6pKcVr2193+D6jUpcV9GIKAgpMfaDeRmkKDils="
	newExpiry  = 1830297600
	fileExpiry = 1803859200
)

const robot = "  # the deploy robot\n  ci1:\n    keys: [\"" + hostKeyB + "\"]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web2], kinds: [cert]}\n"

func TestSetHostDelegationWritesOnlyWhatDecodes(t *testing.T) {
	const hosts = "hosts: {web1: {}, web2: {}}\n"
	tests := []struct {
		name         string
		file         string
		wantID       string
		wantExpires  int64
		wantAccounts []string
		wantText     string
	}{
		{name: "a file with no delegations section", file: hosts, wantID: "web1", wantExpires: newExpiry},
		{name: "a block section with a comment and another delegation", file: "# my policy\n" + hosts + "delegations:\n" + robot,
			wantID: "web1", wantExpires: newExpiry, wantText: "# the deploy robot"},
		{name: "a flow section that has an entry", file: hosts + `delegations: {ci1: {keys: ["` + hostKeyB + `"], quorum: 1, expires: 2027-03-01T00:00:00Z, scope: {hosts: [web2], kinds: [cert]}}}` + "\n",
			wantID: "web1", wantExpires: newExpiry},
		{name: "a delegation of the host under another ID, whose scope and expiry stay as the owner left them",
			file:   hosts + "delegations:\n" + robot + "  # the owner's note\n  ci2:\n    keys: [\"" + hostKeyB + "\"]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert], accounts: [deploy]}\n    host: web1\n",
			wantID: "ci2", wantExpires: fileExpiry, wantAccounts: []string{"deploy"}, wantText: "# the owner's note"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before, found := Decode([]byte(tc.file))
			if len(found) != 0 {
				t.Fatalf("the row's own file does not read: %v", found)
			}
			got, id, err := SetHostDelegation([]byte(tc.file), "web1", hostKeyA, newExpiry)
			if err != nil {
				t.Fatalf("SetHostDelegation: %v", err)
			}
			after, found := Decode(got)
			if len(found) != 0 {
				t.Fatalf("the result does not read as a policy file: %v\n%s", found, got)
			}
			d, ok := after.Delegations.Get(tc.wantID)
			if id != tc.wantID || !ok || d.Host != "web1" || !slices.Equal(itemsOf(d.Keys), []string{hostKeyA}) || d.Quorum != 1 || d.Expires != tc.wantExpires ||
				!slices.Equal(itemsOf(d.Scope.Hosts), []string{"web1"}) || !slices.Equal(itemsOf(d.Scope.Kinds), []string{"cert"}) || !slices.Equal(itemsOf(d.Scope.Accounts), tc.wantAccounts) {
				t.Errorf("the delegation of web1 is %q: %+v, want %s with the key, quorum 1, the expiry %d and the accounts %v\n%s", id, d, tc.wantID, tc.wantExpires, tc.wantAccounts, got)
			}
			for other := range before.Delegations.All() {
				if other.Name == tc.wantID {
					continue
				}
				if now, _ := after.Delegations.Get(other.Name); encodeOf(t, now) != encodeOf(t, other.Value) {
					t.Errorf("the delegation %s changed:\n%s", other.Name, got)
				}
			}
			if tc.wantText != "" && !strings.Contains(string(got), tc.wantText) {
				t.Errorf("the comment %q was dropped:\n%s", tc.wantText, got)
			}
		})
	}
}

func TestSetHostDelegationRefusesWhatWouldOverwriteTheOwnersFile(t *testing.T) {
	entry := func(id, host string) string {
		return "  " + id + ":\n    keys: [\"" + hostKeyB + "\"]\n    quorum: 1\n    expires: 2027-03-01T00:00:00Z\n    scope: {hosts: [web1], kinds: [cert]}\n" + host
	}
	tests := []struct {
		name     string
		file     string
		host     string
		wantErr  error
		wantText string
	}{
		{name: "an owner delegation of the host's name, with no host", file: "hosts: {web1: {}}\ndelegations:\n" + entry("web1", ""), host: "web1", wantErr: ErrNoDelegationID},
		{name: "a delegation of the host's name that is another host's", file: "hosts: {web1: {}, web2: {}}\ndelegations:\n" + entry("web1", "    host: web2\n"), host: "web1", wantErr: ErrNoDelegationID},
		{name: "a host name with a dot, which is no delegation ID", file: "hosts: {web1.lan: {}}\n", host: "web1.lan", wantErr: ErrNoDelegationID},
		{name: "2 delegations for the host", file: "hosts: {web1: {}}\ndelegations:\n" + entry("ci1", "    host: web1\n") + entry("ci2", "    host: web1\n"), host: "web1", wantText: "2 delegations"},
		{name: "a file that does not read", file: "hosts: [", host: "web1", wantText: "does not read"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, id, err := SetHostDelegation([]byte(tc.file), tc.host, hostKeyA, newExpiry)
			switch {
			case err == nil:
				t.Fatalf("SetHostDelegation returned %q with ID %q, want a refusal", got, id)
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr), tc.wantErr == nil && errors.Is(err, ErrNoDelegationID), !strings.Contains(err.Error(), tc.wantText):
				t.Errorf("SetHostDelegation = %v, want %v and the text %q", err, tc.wantErr, tc.wantText)
			}
			if got != nil || id != "" {
				t.Errorf("a refusal returned %q with ID %q", got, id)
			}
		})
	}
}

func itemsOf(l policydoc.List[string]) []string {
	var out []string
	for _, s := range l.All() {
		out = append(out, s)
	}
	return out
}

func encodeOf(t *testing.T, d policydoc.Delegation) string {
	t.Helper()
	raw, err := canon.Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
