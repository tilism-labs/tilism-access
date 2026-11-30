package enrol

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

func keyLine(t *testing.T) (line, fingerprint string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n"), ssh.FingerprintSHA256(k)
}

func entries[V any](t *testing.T, pairs ...bundle.Entry[V]) bundle.Entries[V] {
	t.Helper()
	e, err := bundle.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestWithheldNamesWhatARefusingHostStillGives(t *testing.T) {
	t.Parallel()
	admin, adminFP := keyLine(t)
	other, _ := keyLine(t)
	emergency, emergencyFP := keyLine(t)
	delegation := func(expires int64) bundle.Entries[bundle.Delegation] {
		return entries(t, bundle.Entry[bundle.Delegation]{Name: "ci", Value: bundle.Delegation{Keys: bundle.NewList(other), Quorum: 1, Expires: expires,
			Scope: bundle.DelegationScope{Hosts: bundle.NewList("web1"), Kinds: bundle.NewList("policy"), Accounts: bundle.NewList("deploy")}}})
	}
	applied := bundle.Grants{AdminKeys: bundle.NewList(admin, other), BreakGlass: bundle.NewList(emergency),
		Roles:       entries(t, bundle.Entry[bundle.AccessRole]{Name: "deploy", Value: bundle.AccessRole{Account: "deploy", Sudo: bundle.NewList("/bin/true")}}),
		Delegations: delegation(1000),
		Accounts: entries(t, bundle.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{
			Delegated: entries(t, bundle.Entry[bundle.List[string]]{Name: "ci", Value: bundle.NewList("deploy@web1")})}}),
	}
	report := hostreport.AppliedReport{Host: "web1", Hash: "sha256:" + strings.Repeat("a", 64), Version: 8,
		Rejected: hostreport.Rejection{Hash: "sha256:" + strings.Repeat("b", 64), Version: 9, Text: "sshd -t failed"}}
	const refusal = `refused version 9 with "sshd -t failed" and still runs version 8, which still gives what you removed, listed below. Fix the cause and publish again`
	const noRevocation = ". No revocation takes it away there, because a host skips the revocation of a key that the document it runs lists as an admin or emergency key"
	tests := []struct {
		name   string
		remove func(g *bundle.Grants)
		want   []string
	}{
		{name: "an admin key", remove: func(g *bundle.Grants) { g.AdminKeys = bundle.NewList(other) },
			want: []string{refusal, "still gives what you removed: the admin key " + adminFP + noRevocation}},
		{name: "an emergency key", remove: func(g *bundle.Grants) { g.BreakGlass = bundle.NewList[string]() },
			want: []string{refusal, "still gives what you removed: the emergency key " + emergencyFP + noRevocation}},
		{name: "a sudo rule, which no record entry names", remove: func(g *bundle.Grants) { g.Roles = bundle.Entries[bundle.AccessRole]{} },
			want: []string{refusal, `still gives what you removed: account "deploy" may run "/bin/true" as root`}},
		{name: "a principal that a delegate added", remove: func(g *bundle.Grants) { g.Accounts = bundle.Entries[bundle.Account]{} },
			want: []string{refusal, `still gives what you removed: the login "deploy@web1" on account "deploy" that the delegation "ci" added`}},
		{name: "a delegation that the owner renewed until later, which removes nothing", remove: func(g *bundle.Grants) { g.Delegations = delegation(2000) }},
		{name: "a delegation that the owner narrowed to end earlier, which the host still gives in full", remove: func(g *bundle.Grants) { g.Delegations = delegation(500) },
			want: []string{refusal, `still gives what you removed: the delegation "ci": 1 of 1 keys, signing "policy" for the accounts "deploy" until 1970-01-01T00:16:40Z`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			head := applied
			tc.remove(&head)
			removed, err := policy.Withheld(applied, head)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range Withheld(report, removed) {
				got = append(got, f.Line())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Withheld says\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}
