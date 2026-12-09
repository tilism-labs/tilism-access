package policydoc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func items[T any](l List[T]) []T {
	var s []T
	for _, v := range l.All() {
		s = append(s, v)
	}
	return s
}

func put[V any](e Entries[V], name string, v V) Entries[V] {
	var pairs []Entry[V]
	for x := range e.All() {
		if x.Name != name {
			pairs = append(pairs, x)
		}
	}
	return ents(append(pairs, Entry[V]{Name: name, Value: v})...)
}

func with(f func(d *Doc)) func() Doc {
	return func() Doc {
		d := baseDoc()
		f(&d)
		return d
	}
}

func addGrant(g Grant) func(d *Doc) {
	return func(d *Doc) { d.Grants = NewList(append(items(d.Grants), g)...) }
}

func hostWith(f func(h *Host)) func(d *Doc) {
	return func(d *Doc) {
		h, _ := d.Hosts.Get("s1")
		f(&h)
		d.Hosts = put(d.Hosts, "s1", h)
	}
}

func delegationWith(f func(x *Delegation)) func(d *Doc) {
	return func(d *Doc) {
		x, _ := d.Delegations.Get("ops")
		f(&x)
		d.Delegations = put(d.Delegations, "ops", x)
	}
}

func hostDelegated(f func(x *Delegation)) func(d *Doc) {
	return func(d *Doc) {
		x := Delegation{
			Host: "s1", Keys: NewList(keyN(14)), Quorum: 1, Expires: 1_900_000_000,
			Scope: Scope{Hosts: NewList("s1"), Kinds: NewList("cert"), Accounts: NewList("deploy")},
		}
		if f != nil {
			f(&x)
		}
		d.Delegations = put(d.Delegations, "web1", x)
	}
}

func s2OwnedBy(d *Doc, user string) {
	h, _ := d.Hosts.Get("s2")
	h.Target = ""
	if user != "" {
		h.Target = user + "@s2.example.test"
	}
	d.Hosts = put(d.Hosts, "s2", h)
}

func roleWith(f func(r *Role)) func(d *Doc) {
	return func(d *Doc) {
		r, _ := d.Roles.Get("deploy")
		f(&r)
		d.Roles = put(d.Roles, "deploy", r)
	}
}

func otherKey(t *testing.T, c elliptic.Curve) (line, point string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	e, err := k.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), base64.StdEncoding.EncodeToString(e.Bytes())
}

func manyAdmins(n int) List[AdminKey] {
	out := make([]AdminKey, n)
	for i := range out {
		out[i] = AdminKey{Key: keyN(100 + i), Label: fmt.Sprintf("k%02d", i), Kind: "software"}
	}
	return NewList(out...)
}

func TestTheSmallestDocumentBreaksNoRule(t *testing.T) {
	d := Doc{
		Tenant: tenantA, Version: 1, Expires: 1,
		AdminKeys: NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}), AdminThreshold: 1,
	}
	raw, err := Encode(&d)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := ParseDraft(raw); err != nil {
		t.Fatalf("ParseDraft: %v", err)
	}
}

func TestAVendorRunGrantOfARoleInARootGroupParses(t *testing.T) {
	d := baseDoc()
	d.RoutineCAOperator = ""
	d.Roles = put(d.Roles, "web", Role{Account: "app", Groups: NewList("wheel")})
	d.Grants = NewList(Grant{Who: "agent-m", As: "web", On: "s1"})
	raw, err := Encode(&d)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := ParseDraft(raw); err != nil {
		t.Fatalf("ParseDraft: %v", err)
	}
}

func TestAVendorRunGrantOverAnHourParsesWithoutARoutineCA(t *testing.T) {
	d := baseDoc()
	d.RoutineCAOperator, d.RoutineCA, d.CAHost = "", "", CAHost{}
	d.Grants = NewList(Grant{Who: "agent-m", As: "logs", On: "s1", TTL: MaxTTL})
	raw, err := Encode(&d)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := ParseDraft(raw); err != nil {
		t.Fatalf("ParseDraft: %v", err)
	}
}

func TestACertOnlyScopeMayNameTilismRootAccount(t *testing.T) {
	d := baseDoc()
	delegationWith(func(x *Delegation) {
		x.Scope.Kinds, x.Scope.Accounts = NewList("cert"), NewList(names.TilismRootAccount)
	})(&d)
	raw, err := Encode(&d)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := ParseDraft(raw); err != nil {
		t.Fatalf("ParseDraft: %v", err)
	}
}

func TestParseDraftRefusesWhatTheFormatForbids(t *testing.T) {
	tooLong := strings.Repeat("a", 201)
	for _, row := range []struct {
		name string
		doc  func() Doc
		want error
		msg  string
	}{
		{"version 0", with(func(d *Doc) { d.Version = 0 }), ErrInvalid, "first version is 1"},
		{"an expiry before 1970", with(func(d *Doc) { d.Expires = 0 }), ErrInvalid, "expires"},
		{"a first document that has a previous", with(func(d *Doc) { d.Previous = Hash(nil) }), ErrInvalid, "follows no document"},
		{"a later document without a previous", with(func(d *Doc) { d.Version = 2 }), ErrInvalid, "previous"},

		{"an admin key that is not a key", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: "nope", Label: "laptop", Kind: "se"})
			d.AdminThreshold = 1
		}), ErrKey, "admin_keys[0]"},
		// The decoder checks every label before the recovery cap, so a bad label stays Name when the cap is also broken.
		{"a label that is no account name after 5 recovery keys", with(func(d *Doc) {
			var keys []AdminKey
			for i := range bundle.MaxRecoveryKeys + 1 {
				keys = append(keys, AdminKey{Key: keyN(60 + i), Label: fmt.Sprintf("spare-%d", i+1), Kind: "recovery"})
			}
			d.AdminKeys = NewList(append(keys, AdminKey{Key: keyN(70), Label: "Not An Account", Kind: "se"})...)
			d.AdminThreshold = 1
		}), ErrName, "admin_keys[5].label"},
		{"a key in 2 roles", with(func(d *Doc) { d.NarrowingKey = keyN(1) }), ErrKey, "1 role"},
		{"a break-glass key that is the narrowing key", with(func(d *Doc) { d.BreakGlass = NewList(keyN(7)) }), ErrKey, "1 role"},
		{"an agent's key that is an admin key", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(1)}) }), ErrKey, "1 role"},
		{"an agent's key that is the FIDO twin of an admin key", with(func(d *Doc) {
			d.Agents = put(d.Agents, "agent-n", Agent{Key: lineOf(fidoTwinOf(t, signerN(1).PublicKey()))})
		}), ErrKey, "1 role"},
		{"a delegate's key that is an admin key", with(delegationWith(func(x *Delegation) { x.Keys = NewList(keyN(1), keyN(13)) })), ErrKey, "1 role"},
		{"a read key that is neither P-384 nor P-256", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: keyN(14), Device: "phone"})
		}), ErrKey, "a read key is ecdsa-sha2-nistp384 or ecdsa-sha2-nistp256"},
		{"a seal key that is the point of its own P-256 read key", with(func(d *Doc) {
			line, point := otherKey(t, elliptic.P256())
			d.ReadKeys = NewList(ReadKey{Key: line, Device: "phone", SealKey: point})
		}), ErrKey, "read_keys[0].seal_key"},
		{"a seal key that is the point of a FIDO P-256 admin key", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: lineOf(skKeyN(3)), Label: "laptop", Kind: "sk"})
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "laptop", SealKey: base64.StdEncoding.EncodeToString(skPoint(3))})
		}), ErrKey, "read_keys[0].seal_key"},
		{"a seal key that is the all-zero point, which is off the curve", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: pointKey(4)})
		}), ErrKey, "read_keys[0].seal_key"},
		{"a seal key that is the point at infinity, P-256's 1 point of low order", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: pointKey(0)})
		}), ErrKey, "read_keys[0].seal_key"},
		{"2 read keys with 1 seal key", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: sealKeyN(1)}, ReadKey{Key: p384N(14), Device: "laptop", SealKey: sealKeyN(1)})
		}), ErrKey, "read_keys[1].seal_key"},
		{"a sync key that is not P-384", with(func(d *Doc) {
			line, _ := otherKey(t, elliptic.P256())
			d.SyncKeys = NewList(line)
		}), ErrKey, "a sync key is ecdsa-sha2-nistp384"},

		{"a threshold over the number of admin keys", with(func(d *Doc) { d.AdminThreshold = 4 }), ErrInvalid, "admin_threshold"},
		{"a threshold over 15", with(func(d *Doc) { d.AdminKeys, d.AdminThreshold = manyAdmins(16), 16; d.ReadKeys = List[ReadKey]{} }),
			ErrInvalid, "at most 15"},
		{"an admin label that is not a name", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "My Laptop", Kind: "se"})
			d.AdminThreshold, d.ReadKeys = 1, List[ReadKey]{}
		}), ErrName, "label"},
		{"2 admin keys with 1 label", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: keyN(2), Label: "laptop", Kind: "se"})
			d.AdminThreshold, d.ReadKeys = 1, List[ReadKey]{}
		}), ErrInvalid, "another admin key's"},
		{"an admin kind that does not exist", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "tpm"})
			d.AdminThreshold, d.ReadKeys = 1, List[ReadKey]{}
		}), ErrInvalid, "kind"},
		{"a read key for a device that is no admin label", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "tablet"})
		}), ErrInvalid, "label of no admin key"},
		{"2 read keys for 1 device", with(func(d *Doc) {
			d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone"}, ReadKey{Key: p384N(14), Device: "phone"})
		}), ErrInvalid, "another read key"},

		{"a routine_ca_operator that is not customer", with(func(d *Doc) { d.RoutineCAOperator = "vendor" }), ErrInvalid, "routine_ca_operator"},
		{"sync hours over a year", with(func(d *Doc) { d.RoutineSyncHours = 24*366 + 1 }), ErrInvalid, "over a year"},
		{"sync hours without a sync key", with(func(d *Doc) { d.SyncKeys = List[string]{} }), ErrInvalid, "needs sync keys"},
		{"a CA host without a relay key", with(func(d *Doc) { d.CAHost = CAHost{Name: "ca.example.test"} }), ErrInvalid, "needs a name and a relay_key"},
		{"a CA host whose name is not a host name", with(func(d *Doc) { d.CAHost.Name = "ca host" }), ErrName, "ca_host.name"},
		{"a CA host with no routine CA", with(func(d *Doc) { d.RoutineCA = "" }), ErrInvalid, "has none"},

		{"a host name in upper case", with(func(d *Doc) { d.Hosts = put(d.Hosts, "S3", Host{}) }), ErrName, "host name"},
		{"an alias that is not a host name", with(hostWith(func(h *Host) { h.Names = NewList("-o") })), ErrName, "name"},
		{"a host name that another host has as an alias", with(hostWith(func(h *Host) { h.Names = NewList("s2") })), ErrName, "also a name or address"},
		{"an alias that another host has", with(func(d *Doc) { d.Hosts = put(d.Hosts, "s2", Host{Names: NewList("s1-alias")}) }), ErrName, "also a name or address"},
		{"an address that another host has", with(hostWith(func(h *Host) { h.Addrs = NewList("192.0.2.11") })), ErrName, "also a name or address"},
		{"an address in 2 spellings", with(hostWith(func(h *Host) { h.Addrs = NewList("192.0.2.010") })), ErrName, "addrs[0]"},
		{"a host whose key is another host's address in another notation", with(func(d *Doc) { d.Hosts = put(d.Hosts, "192.0.2.011", Host{}) }), ErrName, "host name"},
		{"an alias that ssh reads as another host's address", with(hostWith(func(h *Host) { h.Names = NewList("3221225995") })), ErrName, "names[0]"},
		{"an address with a zone", with(hostWith(func(h *Host) { h.Addrs = NewList("fe80::1%eth0") })), ErrName, "addrs[0]"},
		{"a tag in upper case", with(hostWith(func(h *Host) { h.Tags = NewList("Web") })), ErrName, "tag"},
		{"an alias that is the reserved CA host name", with(hostWith(func(h *Host) { h.Names = NewList(names.HostedCAHost) })), ErrName, "reserved CA host name"},
		{"a port over 65535", with(hostWith(func(h *Host) { h.Port = 65536 })), ErrInvalid, "port"},
		{"a target that is an option", with(hostWith(func(h *Host) { h.Target = "-n@s1.example.test" })), ErrName, "target"},
		{"a host role whose group is not a name", with(hostWith(func(h *Host) {
			h.Roles = ents(Entry[Role]{Name: "logs", Value: Role{Account: "logs", Groups: NewList("a b")}})
		})), ErrName, `hosts["s1"].roles["logs"].groups[0]`},
		{"a root account and no target", with(func(d *Doc) { s2OwnedBy(d, "") }), ErrInvalid, "no target"},
		{"a root account and a target user that is root", with(func(d *Doc) { s2OwnedBy(d, "root") }), ErrInvalid, "root or its root account"},
		{"a root account and a target user that is a reserved name", with(func(d *Doc) { s2OwnedBy(d, "operator") }), ErrName, "reserved"},
		{"a root account and a target user that is the root account", with(func(d *Doc) { s2OwnedBy(d, "admin") }), ErrInvalid, "root or its root account"},
		{"a root account and a target user that is tlmaccess-root, which this host does not have as its root account", with(func(d *Doc) { s2OwnedBy(d, names.TilismRootAccount) }),
			ErrName, "Tilism Access's root account"},
		{"a root account that is not a name", with(hostWith(func(h *Host) { h.RootAccount = "Admin" })), ErrName, "root_account"},
		{"a host role that replaces no global role", with(hostWith(func(h *Host) {
			h.Roles = ents(Entry[Role]{Name: "ops", Value: Role{Account: "ops"}})
		})), ErrInvalid, "replaces no global role"},
		{"a host role that changes the account", with(hostWith(func(h *Host) {
			h.Roles = ents(Entry[Role]{Name: "logs", Value: Role{Account: "other"}})
		})), ErrInvalid, "replaces no global role"},

		{"a role name that is not a name", with(func(d *Doc) { d.Roles = put(d.Roles, "Ops", Role{Account: "ops"}) }), ErrName, "name"},
		{"a role whose account is root", with(roleWith(func(r *Role) { r.Account = "root" })), ErrName, "account"},
		{"a group that is not a name", with(roleWith(func(r *Role) { r.Groups = NewList("a b") })), ErrName, `roles["deploy"].groups[0]`},
		{"a role whose account is toor", with(roleWith(func(r *Role) { r.Account = "toor" })), ErrName, "account"},
		{"a role whose account is a host's root account", with(roleWith(func(r *Role) { r.Account = "admin" })), ErrName, "account"},
		{"a run-as user that is a host's root account", with(roleWith(func(r *Role) {
			r.SudoAs = ents(Entry[List[string]]{Name: "admin", Value: NewList("/usr/bin/id")})
		})), ErrName, "run-as user"},
		{"a role whose account is the owner's account on a host with a root account", with(func(d *Doc) {
			roleWith(func(r *Role) { r.Account = "aaraj" })(d)
		}), ErrName, "account"},
		{"a run-as user that is the owner's account on a host with a root account", with(func(d *Doc) {
			roleWith(func(r *Role) { r.SudoAs = ents(Entry[List[string]]{Name: "aaraj", Value: NewList("/usr/bin/id")}) })(d)
		}), ErrName, "run-as user"},
		{"a run-as user that is root", with(roleWith(func(r *Role) {
			r.SudoAs = ents(Entry[List[string]]{Name: "root", Value: NewList("/usr/bin/id")})
		})), ErrName, "run-as user"},
		{"a role whose account is tlmaccess-root, which no host has as its root account", with(roleWith(func(r *Role) { r.Account = names.TilismRootAccount })),
			ErrName, "account"},

		{"an agent called owner", with(func(d *Doc) { d.Agents = put(d.Agents, "owner", Agent{Key: keyN(20)}) }), ErrName, "agent name"},
		{"an agent called owner-login", with(func(d *Doc) { d.Agents = put(d.Agents, "owner-login", Agent{Key: keyN(20)}) }), ErrName, "agent name"},
		{"an agent called tlmaccess-root", with(func(d *Doc) { d.Agents = put(d.Agents, names.TilismRootAccount, Agent{Key: keyN(20)}) }), ErrName, "agent name"},
		{"an agent from a prefix that is not one", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "192.0.2.5/33"}) }),
			ErrName, "from"},
		{"an agent from a prefix in upper case", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "2001:DB8::/32"}) }),
			ErrName, "from"},
		{"an agent from 1 IPv4 host written as a /32", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "192.0.2.5/32"}) }),
			ErrName, "from"},
		{"an agent from an IPv4 prefix written as IPv6", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "::ffff:192.0.2.0/120"}) }),
			ErrName, "from"},
		{"an agent from a prefix with host bits set", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "192.0.2.5/24"}) }),
			ErrName, "from"},
		{"an agent from an IPv4 address written as IPv6", with(func(d *Doc) { d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: "::ffff:192.0.2.5"}) }),
			ErrName, "from"},
		{"an agent from a list over 200 bytes", with(func(d *Doc) {
			d.Agents = put(d.Agents, "agent-n", Agent{Key: keyN(11), From: strings.Repeat("192.0.2.5,", 21) + "192.0.2.5"})
		}), ErrName, "from"},

		{"a grant as a name that is not one", with(addGrant(Grant{Who: "owner", As: "Deploy", On: "*"})), ErrName, "as"},
		{"a grant on a host that the document does not have", with(addGrant(Grant{Who: "owner", As: "deploy", On: "s9"})), ErrInvalid, "no host"},
		{"a grant on a tag that no host has", with(addGrant(Grant{Who: "owner", As: "deploy", On: "tag:gone"})), ErrInvalid, "no host has"},
		{"a grant for an agent that is not declared", with(addGrant(Grant{Who: "agent-x", As: "logs", On: "*"})), ErrInvalid, "neither"},
		{"an owner grant with a ttl", with(addGrant(Grant{Who: "owner", As: "deploy", On: "*", TTL: 600})), ErrInvalid, "only who, as and on"},
		{"an approval that is not required", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Approval: "optional", Max: 600})), ErrInvalid, "approval"},
		{"an approval grant with no max", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Approval: "required"})), ErrInvalid, "max_s"},
		{"an approval grant with a max over a day", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Approval: "required", Max: 86401})), ErrInvalid, "max_s"},
		{"an approval grant that is also an envelope", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Approval: "required", Max: 600, Envelope: true})),
			ErrInvalid, "has only who, as, on and max_s"},
		{"an envelope that is not for root", with(addGrant(Grant{Who: "agent-m", As: "deploy", On: "*", Envelope: true, TTL: 600})), ErrInvalid, "for as root"},
		{"an envelope over an hour", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Envelope: true, TTL: 3601})), ErrInvalid, "for an envelope"},
		{"an envelope that lists no command", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Envelope: true, TTL: 600})), ErrInvalid, "at least 1 command"},
		{"an envelope command that is not printable", with(addGrant(Grant{Who: "agent-m", As: "root", On: "*", Envelope: true, TTL: 600, Commands: NewList("/bin/\x01")})),
			ErrName, "command"},
		{"a routine grant with a max", with(addGrant(Grant{Who: "agent-m", As: "logs", On: "*", Max: 600})), ErrInvalid, "is routine"},
		{"a routine grant under a minute", with(addGrant(Grant{Who: "agent-m", As: "logs", On: "*", TTL: 30})), ErrInvalid, "ttl_s"},
		{"a routine command over 200 bytes", with(addGrant(Grant{Who: "agent-m", As: "logs", On: "*", Command: "/" + tooLong})), ErrName, "command"},
		{"a routine grant to a role that is not declared", with(addGrant(Grant{Who: "agent-m", As: "ops", On: "*"})), ErrInvalid, "no role"},

		{"a delegation called routine", with(func(d *Doc) { d.Delegations = put(d.Delegations, "routine", Delegation{}) }), ErrName, "delegation ID"},
		{"a delegation called tlmaccess-root", with(func(d *Doc) { d.Delegations = put(d.Delegations, names.TilismRootAccount, Delegation{}) }), ErrName, "delegation ID"},
		{"a quorum of 0", with(delegationWith(func(x *Delegation) { x.Quorum = 0 })), ErrInvalid, "quorum"},
		{"a quorum over the delegate's keys", with(delegationWith(func(x *Delegation) { x.Quorum = 3 })), ErrInvalid, "quorum"},
		{"a delegation without an expiry", with(delegationWith(func(x *Delegation) { x.Expires = 0 })), ErrInvalid, "expires"},
		{"a scope without hosts", with(delegationWith(func(x *Delegation) { x.Scope.Hosts = List[string]{} })), ErrInvalid, "required"},
		{"a scope kind that does not exist", with(delegationWith(func(x *Delegation) { x.Scope.Kinds = NewList("cert", "admin") })), ErrInvalid, "unknown kind"},
		{"a scope host that the document does not have", with(delegationWith(func(x *Delegation) { x.Scope.Hosts = NewList("s9") })), ErrInvalid, "no host"},
		{"a scope account that is not a name", with(delegationWith(func(x *Delegation) { x.Scope.Accounts = NewList("A") })), ErrName, "account"},
		{"a scope account that is tlmaccess-root, in a delegation that signs documents", with(delegationWith(func(x *Delegation) {
			x.Scope.Kinds, x.Scope.Accounts = NewList("cert", "policy"), NewList(names.TilismRootAccount)
		})), ErrName, "account"},
		{"a scope agent that is not declared", with(delegationWith(func(x *Delegation) { x.Scope.Agents = NewList("agent-x") })), ErrInvalid, "no agent"},
		{"a scope command that is not printable", with(delegationWith(func(x *Delegation) { x.Scope.Commands = NewList("\x7f") })), ErrName, "command"},
		{"a scope lifetime under a minute", with(delegationWith(func(x *Delegation) { x.Scope.MaxTTL = 30 })), ErrInvalid, "max_ttl_s"},

		{"a delegation's host that is no host of the document", with(hostDelegated(func(x *Delegation) {
			x.Host, x.Scope.Hosts = "s9", NewList("s9")
		})), ErrInvalid, "is not the key of a host"},
		{"a delegation's host with the kind policy", with(hostDelegated(func(x *Delegation) { x.Scope.Kinds = NewList("policy") })),
			ErrInvalid, `delegations["web1"].scope.kinds`},
		{"a delegation's host with another host in the scope", with(hostDelegated(func(x *Delegation) { x.Scope.Hosts = NewList("s2") })),
			ErrInvalid, `delegations["web1"].scope.hosts`},

		{"a service URL without a pin", with(func(d *Doc) { d.Services.CoordinatorPin = "" }), ErrInvalid, "coordinator: svc"},
		{"a service URL in 2 spellings", with(func(d *Doc) { d.Services.CAURL = "https://ca.example.test:443" }), ErrInvalid, "one spelling"},
		{"a console URL in 2 spellings", with(func(d *Doc) { d.Services.ConsoleURL = "https://console.example.test:443" }), ErrInvalid, "one spelling"},
		{"a CA pin without its root", with(func(d *Doc) { d.Services.CAPin = "ca-sha256:" + strings.Repeat("c", 64) }), ErrInvalid, "ca: svc"},
		{"a coordinator root of 8,193 bytes as written", with(func(d *Doc) { d.Services.CoordinatorRoot = strings.Repeat("A", 8193) }), ErrLimit, "more than 8192 bytes"},

		{"an envelope under the vendor's CA", with(func(d *Doc) { d.RoutineCAOperator = "" }), ErrInvalid, "envelope"},
		{"a routine grant of a role with sudo under the vendor's CA", with(func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Grants = NewList(Grant{Who: "agent-m", As: "deploy", On: "*"})
		}), ErrInvalid, "has sudo"},
		{"a routine grant of a role that has sudo on 1 host under the vendor's CA", with(func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Roles = put(d.Roles, "deploy", Role{Account: "deploy"})
			d.Hosts = put(d.Hosts, "s2", Host{Roles: ents(Entry[Role]{Name: "deploy", Value: Role{Account: "deploy", Sudo: NewList("/usr/bin/id")}})})
			d.Grants = NewList(Grant{Who: "agent-m", As: "deploy", On: "s1"})
		}), ErrInvalid, "has sudo"},
		{"a routine grant of a role without sudo whose account a role with sudo has under the vendor's CA", with(func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Roles = put(d.Roles, "pusher", Role{Account: "deploy"})
			d.Grants = NewList(Grant{Who: "agent-m", As: "pusher", On: "s1"})
		}), ErrInvalid, "has sudo"},
		{"a routine grant of a role that runs commands as an account with sudo under the vendor's CA", with(func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Roles = put(d.Roles, "web", Role{Account: "app", SudoAs: ents(Entry[List[string]]{Name: "deploy", Value: NewList("/bin/sh")})})
			d.Grants = NewList(Grant{Who: "agent-m", As: "web", On: "s1"})
		}), ErrInvalid, `runs commands as "deploy"`},
		{"a routine grant of 3,601 seconds under the vendor's CA", with(func(d *Doc) {
			d.RoutineCAOperator = ""
			d.Grants = NewList(Grant{Who: "agent-m", As: "logs", On: "s1", TTL: MaxVendorRoutineTTL + 1})
		}), ErrInvalid, "whose certificates last at most 3600"},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := row.doc()
			check := func(what string, err error) {
				t.Helper()
				if !errors.Is(err, row.want) || !strings.Contains(err.Error(), row.msg) {
					t.Errorf("%s = %v; want %v with %q", what, err, row.want, row.msg)
				}
			}
			_, err := Encode(&d)
			check("Encode", err)
			_, err = ParseDraft(encoded(t, d))
			check("ParseDraft", err)
		})
	}
}

func TestRefusalsOfAFieldCarryItsPath(t *testing.T) {
	for _, row := range []struct {
		name string
		doc  func() Doc
		want error
		path string
	}{
		{"a field of the document", with(func(d *Doc) { d.Version = 0 }), ErrInvalid, "version"},
		{"a field of a list element", with(func(d *Doc) {
			d.AdminKeys = NewList(AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"}, AdminKey{Key: keyN(2), Label: "phone", Kind: "nope"})
			d.AdminThreshold = 1
		}), ErrInvalid, "admin_keys[1].kind"},
		{"an element of a list of an Entries value", with(hostWith(func(h *Host) { h.Addrs = NewList("192.0.2.10", "192.0.2.010") })), ErrName, `hosts["s1"].addrs[1]`},
		{"an Entries key that needs quoting", with(func(d *Doc) { d.Hosts = put(d.Hosts, `a"b`, Host{}) }), ErrName, `hosts["a\"b"]`},
		{"a list element 2 structs down in an Entries value", with(delegationWith(func(x *Delegation) { x.Scope.Agents = NewList("agent-m", "agent-x") })),
			ErrInvalid, `delegations["ops"].scope.agents[1]`},
		{"a key that is in 2 places", with(delegationWith(func(x *Delegation) { x.Keys = NewList(keyN(12), keyN(1)) })), ErrKey, `delegations["ops"].keys[1]`},
	} {
		t.Run(row.name, func(t *testing.T) {
			_, err := ParseDraft(encoded(t, row.doc()))
			var fe *FieldError
			if !errors.Is(err, row.want) || !errors.As(err, &fe) || fe.Path != row.path {
				t.Errorf("ParseDraft = %v; want %v at %q", err, row.want, row.path)
			}
		})
	}
}

func TestExpiresAcceptsMaxExpires(t *testing.T) {
	for _, field := range []struct {
		name string
		set  func(d *Doc, expires int64)
	}{
		{"the policy's", func(d *Doc, expires int64) { d.Expires = expires }},
		{"a delegation's", func(d *Doc, expires int64) { delegationWith(func(x *Delegation) { x.Expires = expires })(d) }},
	} {
		t.Run(field.name, func(t *testing.T) {
			at := baseDoc()
			field.set(&at, MaxExpires)
			if _, err := ParseDraft(encoded(t, at)); err != nil {
				t.Errorf("ParseDraft of the cap = %v; want it accepted", err)
			}
		})
	}
}

func TestEncodeRefusesWhatParseWould(t *testing.T) {
	d := baseDoc()
	d.AdminKeys, d.AdminThreshold, d.ReadKeys = manyAdmins(17), 1, List[ReadKey]{}
	if _, err := Encode(&d); !errors.Is(err, ErrLimit) {
		t.Errorf("Encode = %v; want ErrLimit", err)
	}
}

func TestARoleMayTakeTheTargetUserOnAHostWithNoRootAccount(t *testing.T) {
	d := baseDoc()
	s2, _ := d.Hosts.Get("s2")
	s2.RootAccount = ""
	d.Hosts = put(d.Hosts, "s2", s2)
	roleWith(func(r *Role) { r.Account = "aaraj" })(&d)
	if _, err := Encode(&d); err != nil {
		t.Errorf("Encode: %v", err)
	}
}

func TestAHostWithARootAccountNeedsNoTargetWhenThereAreNoBreakGlassKeys(t *testing.T) {
	d := baseDoc()
	d.BreakGlass = NewList[string]()
	s2OwnedBy(&d, "")
	if _, err := Encode(&d); err != nil {
		t.Errorf("Encode: %v", err)
	}
}

func TestSudoStringsAreNotRead(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(d *Doc)
	}{
		{"a sudo command that is the keyword ALL", roleWith(func(r *Role) { r.Sudo = NewList("ALL") })},
		{"a sudo_as command that is no path", roleWith(func(r *Role) {
			r.SudoAs = ents(Entry[List[string]]{Name: "postgres", Value: NewList("not a command, (ALL) NOPASSWD: ALL")})
		})},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			row.edit(&d)
			raw, err := Encode(&d)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if _, err := ParseDraft(raw); err != nil {
				t.Errorf("ParseDraft: %v", err)
			}
		})
	}
}

func TestSplitTargetAndOwnerAccount(t *testing.T) {
	for _, row := range []struct {
		name        string
		target      string
		rootAccount string
		user, host  string
		ok          bool
		owner       string
	}{
		{"a host name", "aaraj@s2.example.test", "", "aaraj", "s2.example.test", true, ""},
		{"an address", "_svc@2001:db8::5", "", "_svc", "2001:db8::5", true, ""},
		{"no at sign", "s2.example.test", "", "", "", false, ""},
		{"2 at signs", "a@b@s2.example.test", "adm", "", "", false, ""},
		{"a user that is not an account name", "Aaraj@s2.example.test", "", "", "", false, ""},
		{"a host name in upper case", "aaraj@S2.example.test", "", "", "", false, ""},
		{"a root account and a user", "aaraj@s2.example.test", "adm", "aaraj", "s2.example.test", true, "aaraj"},
		{"a root account and no target", "", "adm", "", "", false, ""},
	} {
		t.Run(row.name, func(t *testing.T) {
			if user, host, ok := SplitTarget(row.target); user != row.user || host != row.host || ok != row.ok {
				t.Errorf("SplitTarget(%q) = %q, %q, %t; want %q, %q, %t", row.target, user, host, ok, row.user, row.host, row.ok)
			}
			if owner := (Host{Target: row.target, RootAccount: row.rootAccount}).OwnerAccount(); owner != row.owner {
				t.Errorf("OwnerAccount = %q; want %q", owner, row.owner)
			}
		})
	}
}

func TestParseDraftRefusesAFieldOfTheRetiredFormat(t *testing.T) {
	raw := string(encoded(t, baseDoc()))
	for _, row := range []struct{ name, at, add string }{
		{"a rebase kind", `"narrowing_key":`, `"kind":"rebase",`},
		{"an agent generation", `"key":"` + keyN(10), `"generation":1,`},
		{"ssh arguments of a host", `"strict":true`, `"ssh":["-p","22"],`},
	} {
		t.Run(row.name, func(t *testing.T) {
			in := strings.Replace(raw, row.at, row.add+row.at, 1)
			if in == raw {
				t.Fatalf("%q is not in the document", row.at)
			}
			if _, err := ParseDraft([]byte(in)); !errors.Is(err, ErrUnknownField) {
				t.Errorf("ParseDraft = %v; want ErrUnknownField", err)
			}
		})
	}
}
