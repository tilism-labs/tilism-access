package sshconfig

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The certificate's only principals on a host are the owner's accounts there, so a User outside them is refused by sshd.
func TestABlocksUserIsAnAccountThatTheOwnersGrantsGiveThere(t *testing.T) {
	rescue := policydoc.Host{Target: "ops@db1.example.test", RootAccount: "rescue"}
	rows := []struct {
		name  string
		setup func(f *fixture)
		users map[string]string
		notes []string
	}{
		{
			name: "the target's user is one of the granted accounts",
			setup: func(f *fixture) {
				f.add("web1", targetOf("ops@web1.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("deploy", "web1"), ownerGrant("ops", "web1")}
			},
			users: map[string]string{"web1": "ops"},
		},
		{
			name: "the target's user is not granted and 1 other account is",
			setup: func(f *fixture) {
				f.add("web1", targetOf("root@web1.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("aarajh", "web1")}
			},
			users: map[string]string{"web1": "aarajh"},
		},
		{
			name: "the target's user is not granted and several others are",
			setup: func(f *fixture) {
				f.add("web1", targetOf("root@web1.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("deploy", "web1"), ownerGrant("aarajh", "web1"), ownerGrant("zed", "web1")}
			},
			users: map[string]string{"web1": ""},
			notes: []string{"web1: your access covers aarajh, deploy and zed there, so ssh web1 needs a user, such as ssh aarajh@web1."},
		},
		{
			name: "a grant on every host gives each its account, and a grant on 1 host does not leak to another",
			setup: func(f *fixture) {
				f.add("web1", targetOf("root@web1.example.test"))
				f.add("web2", targetOf("root@web2.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("aarajh", "*"), ownerGrant("deploy", "web2")}
			},
			users: map[string]string{"web1": "aarajh", "web2": ""},
			notes: []string{"web2: your access covers aarajh and deploy there, so ssh web2 needs a user, such as ssh aarajh@web2."},
		},
		{
			name:  "no grant covers the host, so the block keeps the target's user",
			setup: func(f *fixture) { f.add("web1", targetOf("root@web1.example.test")) },
			users: map[string]string{"web1": "root"},
		},
		{
			name: "the root account of a host with a root block is not its plain block's user",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1"), ownerGrant("deploy", "db1")}
			},
			users: map[string]string{"db1": "deploy", "root.db1": "rescue"},
		},
		{
			name: "the root account is the only one granted, so the plain block has no user and the note points to the root block",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")}
			},
			users: map[string]string{"db1": "", "root.db1": "rescue"},
			notes: []string{"db1: your access there is the root account, so use ssh root.db1."},
		},
		{
			name: "the root account is the only one granted and its root block was left out, so the plain block still has no user",
			setup: func(f *fixture) {
				f.add("db1", rescue)
				f.add("root.db1", targetOf("ops@other.example.test"))
				f.grants = []policydoc.Grant{ownerGrant("rescue", "db1")}
			},
			users: map[string]string{"db1": "", "root.db1": "ops"},
		},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			res, err := f.writeAll()
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			config := f.config()
			blocks := blocksOf(config)
			for name, want := range tc.users {
				got, _ := option(blocks[name], "User")
				if got != want {
					t.Errorf("the block %s has User %q, want %q:\n%s", name, got, want, config)
				}
			}
			if !slices.Equal(res.Notes, tc.notes) {
				t.Errorf("notes %q, want %q", res.Notes, tc.notes)
			}
		})
	}
}
