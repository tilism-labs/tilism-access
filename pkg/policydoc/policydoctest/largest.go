// Package policydoctest builds policy documents for tests. It is imported only by _test.go files, and internal/repocheck
// refuses any other file that imports it.
package policydoctest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const maxThreshold = 15

// Largest is a legal document with every top-level list and object at its cap, the one that costs the most to hold for
// its size under the byte cap. Its admin keys are adminKeys, in that order, with a quorum of the least of 15 and their
// number.
func Largest(tb testing.TB, adminKeys []string) policydoc.Doc {
	tb.Helper()
	caps := canon.Caps(reflect.TypeFor[policydoc.Doc]())
	if n := len(adminKeys); n == 0 || n > caps[".admin_keys"] {
		tb.Fatalf("Largest takes between 1 and %d admin keys, got %d", caps[".admin_keys"], n)
	}
	key := 0
	nextKey := func() string { key++; return keyN(tb, key) }
	nextP384 := func() string { key++; return p384Key(key) }
	keys := func(path string) policydoc.List[string] {
		out := make([]string, caps[path])
		for i := range out {
			out[i] = nextKey()
		}
		return policydoc.NewList(out...)
	}
	d := policydoc.Doc{
		Tenant: "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74", Version: 1, Expires: 2_000_000_000,
		RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: "ca.example.test"}, RoutineSyncHours: 24,
		Services: policydoc.Services{
			CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: "sha256:" + strings.Repeat("a", 64),
			CAURL: "https://ca.example.test:8443", CAPin: "sha256:" + strings.Repeat("b", 64),
		},
	}
	admins := make([]policydoc.AdminKey, len(adminKeys))
	for i, k := range adminKeys {
		admins[i] = policydoc.AdminKey{Key: k, Label: fmt.Sprintf("k%02d", i), Kind: "se"}
	}
	d.AdminKeys, d.AdminThreshold = policydoc.NewList(admins...), uint64(min(maxThreshold, len(adminKeys)))
	reads := make([]policydoc.ReadKey, caps[".read_keys"])
	for i := range reads {
		reads[i] = policydoc.ReadKey{Key: nextP384(), Device: fmt.Sprintf("k%02d", i)}
	}
	d.ReadKeys = policydoc.NewList(reads...)
	d.RoutineCA, d.NarrowingKey, d.CAHost.RelayKey = nextKey(), nextKey(), nextKey()
	syncs := make([]string, caps[".sync_keys"])
	for i := range syncs {
		syncs[i] = nextP384()
	}
	d.SyncKeys, d.BreakGlass, d.RevokedHostKeys = policydoc.NewList(syncs...), keys(".break_glass"), keys(".revoked_host_keys")

	tags := make([]string, caps[".hosts[].tags"])
	for i := range tags {
		tags[i] = fmt.Sprintf("t%02d", i)
	}
	var hosts []policydoc.Entry[policydoc.Host]
	for i := range caps[".hosts"] {
		hostNames, addrs := make([]string, caps[".hosts[].names"]), make([]string, caps[".hosts[].addrs"])
		for j := range hostNames {
			hostNames[j] = fmt.Sprintf("h%04d-%02d", i, j)
		}
		for j := range addrs {
			addrs[j] = addr(i*len(addrs) + j)
		}
		hosts = append(hosts, policydoc.Entry[policydoc.Host]{Name: fmt.Sprintf("h%04d", i), Value: policydoc.Host{
			Names: policydoc.NewList(hostNames...), Addrs: policydoc.NewList(addrs...), Tags: policydoc.NewList(tags...),
		}})
	}
	d.Hosts = entries(tb, hosts...)

	var agents []policydoc.Entry[policydoc.Agent]
	for i := range caps[".agents"] {
		agents = append(agents, policydoc.Entry[policydoc.Agent]{Name: fmt.Sprintf("a%03d", i), Value: policydoc.Agent{Key: nextKey(), From: "192.0.2.0/24"}})
	}
	d.Agents = entries(tb, agents...)
	var roles []policydoc.Entry[policydoc.Role]
	for i := range caps[".roles"] {
		groups := make([]string, caps[".roles[].groups"])
		for j := range groups {
			groups[j] = fmt.Sprintf("g%02d", j)
		}
		sudo := make([]string, 16)
		for j := range sudo {
			sudo[j] = fmt.Sprintf("/a%d", j)
		}
		roles = append(roles, policydoc.Entry[policydoc.Role]{Name: fmt.Sprintf("r%03d", i), Value: policydoc.Role{
			Account: fmt.Sprintf("u%03d", i), Groups: policydoc.NewList(groups...), Sudo: policydoc.NewList(sudo...),
		}})
	}
	d.Roles = entries(tb, roles...)
	grants := make([]policydoc.Grant, caps[".grants"])
	for i := range grants {
		grants[i] = policydoc.Grant{Who: fmt.Sprintf("a%03d", i%len(agents)), As: fmt.Sprintf("r%03d", i%len(roles)), On: "tag:t00", TTL: 60, Command: "/a"}
	}
	d.Grants = policydoc.NewList(grants...)
	var delegations []policydoc.Entry[policydoc.Delegation]
	for i := range caps[".delegations"] {
		hostsOn := make([]string, caps[".delegations[].scope.hosts"])
		for j := range hostsOn {
			hostsOn[j] = fmt.Sprintf("h%04d", j)
		}
		accounts := make([]string, caps[".delegations[].scope.accounts"])
		for j := range accounts {
			accounts[j] = fmt.Sprintf("u%03d", j)
		}
		agentsOn := make([]string, caps[".delegations[].scope.agents"])
		for j := range agentsOn {
			agentsOn[j] = fmt.Sprintf("a%03d", j)
		}
		commands := make([]string, caps[".delegations[].scope.commands"])
		for j := range commands {
			commands[j] = fmt.Sprintf("/a%d", j)
		}
		delegations = append(delegations, policydoc.Entry[policydoc.Delegation]{Name: fmt.Sprintf("d%02d", i), Value: policydoc.Delegation{
			Keys: keys(".delegations[].keys"), Quorum: 15, Expires: 1_900_000_000,
			Scope: policydoc.Scope{
				Hosts: policydoc.NewList(hostsOn...), Kinds: policydoc.NewList("cert", "policy"), Accounts: policydoc.NewList(accounts...),
				Agents: policydoc.NewList(agentsOn...), Commands: policydoc.NewList(commands...), MaxTTL: 60,
			},
		}})
	}
	d.Delegations = entries(tb, delegations...)
	return d
}

func entries[V any](tb testing.TB, pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	tb.Helper()
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		tb.Fatalf("NewEntries: %v", err)
	}
	return e
}

// AdminKeyLines are n key lines for [Largest]'s adminKeys, each from a fixed seed. Their seeds differ from every other
// key's in the document, so no admin key repeats another key.
func AdminKeyLines(tb testing.TB, n int) []string {
	tb.Helper()
	lines := make([]string, n)
	for i := range lines {
		lines[i] = seededKey(tb, "tlmaccess policydoctest admin key ", i)
	}
	return lines
}

func keyN(tb testing.TB, n int) string {
	tb.Helper()
	return seededKey(tb, "tlmaccess policydoctest key ", n)
}

func seededKey(tb testing.TB, label string, n int) string {
	tb.Helper()
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte(label), uint32(n))) //nolint:gosec // n is a small count
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		tb.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func p384Key(n int) string {
	s := sshsigtest.P384(fmt.Sprint("tlmaccess policydoctest key ", n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func addr(n int) string {
	b := netip.MustParseAddr("2001:db8::").As16()
	b[12], b[13], b[14], b[15] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n) //nolint:gosec // the low 8 bits of each shift are the point
	return netip.AddrFrom16(b).String()
}
