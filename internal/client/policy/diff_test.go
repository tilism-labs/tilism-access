package policy

import (
	"cmp"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func selfSignedRoot(t *testing.T) (pemText, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4_000_000_000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), svc.CAPin(der).String()
}

func sealKeyN(t *testing.T, n int) string {
	t.Helper()
	scalar := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess policy diff test seal key "), uint32(n))) //nolint:gosec // n is a small test number
	k, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func sealFingerprintN(t *testing.T, n int) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sealKeyN(t, n))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// The last check fails for a field of policydoc.Doc that no row names, so a field added to the document is added to the diff,
// or to a row that says why it needs none.
func TestDiffMarksWhatWidensAccess(t *testing.T) {
	swap := func(old, now string) func(string) string {
		return func(text string) string {
			if !strings.Contains(text, old) {
				t.Fatalf("the example has no %q to change", old)
			}
			return strings.Replace(text, old, now, 1)
		}
	}
	keyOf := func(n int) string { return keyN(t, n) }
	fp := func(n int) string { return fingerprint(keyOf(n)) }
	admins := func(extra ...policydoc.AdminKey) policydoc.List[policydoc.AdminKey] {
		return policydoc.NewList(append([]policydoc.AdminKey{
			{Key: keyOf(1), Label: "laptop", Kind: "se"}, {Key: keyOf(2), Label: "phone", Kind: "software"},
		}, extra...)...)
	}
	sealedPhone := func(n int) policydoc.ReadKey {
		return policydoc.ReadKey{Key: p384N(3), Device: "phone", SealKey: sealKeyN(t, n)}
	}
	phoneSealed := func(n int) string {
		return `the read key of "phone" (` + fingerprint(p384N(3)) + `, seal key ` + sealFingerprintN(t, n) + `)`
	}
	phoneUnsealed := `the read key of "phone" (` + fingerprint(p384N(3)) + `, no seal key)`
	withRecovery := policydoc.NewList(policydoc.AdminKey{Key: keyOf(1), Label: "laptop", Kind: "se"}, policydoc.AdminKey{Key: keyOf(2), Label: "phone", Kind: "recovery"})
	const (
		needsRecoveryKey = ", and this change needs a recovery key's signature"
		coordinatorKey   = ", which can delay or deny access and grants none"
	)
	consoleMove := func(from, to, cost string) string {
		return "the console moves from " + from + " to " + to + ", which devices open to sign a browser in" + cost +
			". Passkeys work only at the address where they were made, so every passkey must be added again at the new address. " +
			"If you sign in with Google, GitHub or Apple, that sign-in works at the new address only once your coordination service has registered it with them."
	}
	rootWords := func(pemText string) string { return " with the root " + Verbatim(policydoc.Hash([]byte(pemText))) }
	coordPEM, coordPin := selfSignedRoot(t)
	caPEM, caPin := selfSignedRoot(t)
	const (
		web1     = `  web1:` + "\n" + `    target: ops@web1.example.test` + "\n"
		build    = `  - {who: build-agent, as: dba, on: db1, ttl: 30m}` + "\n"
		ci       = "expires: 2027-03-01T00:00:00Z"
		sudo     = `sudo: ["/usr/bin/systemctl reload nginx"]`
		sudoTwo  = `sudo: ["/usr/bin/systemctl reload nginx", "/usr/bin/systemctl restart nginx"]`
		pgDump   = `postgres: ["/usr/bin/pg_dump --schema-only"]`
		hostTail = `, strict false, sudo true, root account "" and `
		webHost  = `the host "web1", reached as "ops@web1.example.test" on port 0, with the names , the addresses `
		noRoles  = "no roles of its own"
	)
	coordHead := `the services: coordination service "https://coord.example.test" ` + Verbatim("sha256:"+strings.Repeat("0a", 32))
	hostDelegate := func(id, host string, held bool) string {
		words := `the delegate ` + Verbatim(id) + `: 1 of the keys ` + fp(21) + `, until 2027-03-01T00:00:00Z, signing "cert" on ` + Verbatim(host) +
			` for the accounts , the agents  and the commands , up to 0 s`
		if held {
			words += `, held by the host ` + Verbatim(host)
		}
		return words
	}
	heldByWeb1 := func() string {
		return swap("delegations:\n", "delegations:\n"+hostDelegationLine("web1", keyOf(21), "web1", laterExpiry))(readExample(t))
	}
	tests := []struct {
		name    string
		fields  []string
		base    string
		head    func(*Sources)
		file    func(string) string
		next    func(*Sources)
		says    string
		gone    string
		widens  bool
		refusal string
	}{
		{name: "a new version, previous and expiry", fields: []string{"Version", "Previous", "Expires"},
			next: func(s *Sources) {
				s.Version, s.Previous, s.Expires = 4, "sha256:"+strings.Repeat("cd", 32), 2_100_000_000
			}},
		{name: "a tenant that is not this device's", fields: []string{"Tenant"}, refusal: "tenant differs from this device's account",
			next: func(s *Sources) { s.Tenant = tenantB }},
		{name: "a policy whose grants documents do not compile", fields: []string{"Grants"}, refusal: "do not compile",
			file: swap(build, build+"  - {who: build-agent, as: root, on: db1, envelope: true, ttl: 15m, commands: [\"/usr/bin/id -un\"]}\n")},

		{name: "a new admin key", fields: []string{"AdminKeys"}, says: `the admin key "tablet" ("sk", ` + fp(32) + `)`,
			next: func(s *Sources) {
				s.AdminKeys = admins(policydoc.AdminKey{Key: keyOf(32), Label: "tablet", Kind: "sk"})
			}, widens: true},
		{name: "an admin key under a new label", fields: []string{"AdminKeys"}, says: `the admin key "laptop2" ("se", ` + fp(1) + `)`,
			next: func(s *Sources) {
				s.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: keyOf(1), Label: "laptop2", Kind: "se"}, policydoc.AdminKey{Key: keyOf(2), Label: "phone", Kind: "software"})
			}, widens: true},
		{name: "a lower admin threshold", fields: []string{"AdminThreshold"}, says: "a key change needs 1 of your admin keys, and the head needs 2",
			next: func(s *Sources) { s.AdminThreshold = 1 }, widens: true},
		{name: "a higher admin threshold", fields: []string{"AdminThreshold"}, says: "a key change needs 2 of your admin keys, and the head needs 1",
			head: func(s *Sources) { s.AdminThreshold = 1 }},
		{name: "a new read key", fields: []string{"ReadKeys"}, says: `the read key of "laptop" (` + fingerprint(p384N(33)) + `, no seal key)`,
			next: func(s *Sources) {
				s.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: p384N(3), Device: "phone"}, policydoc.ReadKey{Key: p384N(33), Device: "laptop"})
			}, widens: true},
		{name: "a seal key added to a read key", fields: []string{"ReadKeys"}, says: phoneSealed(1),
			gone: phoneUnsealed,
			next: func(s *Sources) { s.ReadKeys = policydoc.NewList(sealedPhone(1)) }, widens: true},
		{name: "a seal key replaced on a read key", fields: []string{"ReadKeys"}, says: phoneSealed(2), gone: phoneSealed(1),
			head: func(s *Sources) { s.ReadKeys = policydoc.NewList(sealedPhone(1)) },
			next: func(s *Sources) { s.ReadKeys = policydoc.NewList(sealedPhone(2)) }, widens: true},
		{name: "a seal key removed from a read key", fields: []string{"ReadKeys"}, says: phoneUnsealed, gone: phoneSealed(1),
			head: func(s *Sources) { s.ReadKeys = policydoc.NewList(sealedPhone(1)) }},
		{name: "another routine CA", fields: []string{"RoutineCA"}, says: "the routine CA " + fp(30) + ", run by customer",
			next: func(s *Sources) { s.RoutineCA = keyOf(30) }, widens: true},
		{name: "an operator of the routine CA that is the owner", fields: []string{"RoutineCAOperator"}, says: "the routine CA " + fp(4) + ", run by customer",
			base: "hosts: {}\n", head: func(s *Sources) { s.RoutineCAOperator = "" }, widens: true},
		{name: "another machine for the routine CA", fields: []string{"CAHost"},
			says: `the machine "ca2.example.test" runs the routine CA, and its relay key is ` + fp(5),
			next: func(s *Sources) { s.CAHost.Name = "ca2.example.test" }, widens: true},
		{name: "the reserved name of the hosted CA, which is no machine", fields: []string{"CAHost"},
			says: "Tilism Access's hosted CA runs the routine CA, and its relay key is " + fp(5),
			next: func(s *Sources) { s.CAHost.Name = names.HostedCAHost }, widens: true},
		{name: "another relay key of the routine CA's machine", fields: []string{"CAHost"},
			says: `the machine "ca.example.test" runs the routine CA, and its relay key is ` + fp(36),
			next: func(s *Sources) { s.CAHost.RelayKey = keyOf(36) }, widens: true},
		{name: "a rotated narrowing key", fields: []string{"NarrowingKey"}, says: "the coordination service's narrowing key " + fp(34) + coordinatorKey,
			next: func(s *Sources) { s.NarrowingKey = keyOf(34) }},
		{name: "a new sync key", fields: []string{"SyncKeys"}, says: "the coordination service's sync key " + fingerprint(p384N(35)) + coordinatorKey,
			next: func(s *Sources) { s.SyncKeys = policydoc.NewList(p384N(7), p384N(35)) }},
		{name: "another certificate authority service", fields: []string{"Services"},
			says: coordHead + ` with the root none, CA "https://ca.example.test" ` + Verbatim("sha256:"+strings.Repeat("0b", 32)) + ` with the root none`,
			next: func(s *Sources) {
				s.Services.CAURL, s.Services.CAPin = "https://ca.example.test", "sha256:"+strings.Repeat("0b", 32)
			}, widens: true},
		{name: "another root of the coordination service", fields: []string{"Services"},
			says: `the services: coordination service "https://coord.example.test" ` + Verbatim(coordPin) + rootWords(coordPEM) + `, CA "" "" with the root none`,
			next: func(s *Sources) { s.Services.CoordinatorPin, s.Services.CoordinatorRoot = coordPin, coordPEM }, widens: true},
		{name: "another root of the certificate authority", fields: []string{"Services"},
			says: coordHead + ` with the root none, CA "https://ca.example.test" ` + Verbatim(caPin) + rootWords(caPEM),
			next: func(s *Sources) {
				s.Services.CAURL, s.Services.CAPin, s.Services.CARoot = "https://ca.example.test", caPin, caPEM
			}, widens: true},
		{name: "another console URL", fields: []string{"Services"}, says: consoleMove(`"https://console.example.test"`, `"https://console2.example.test"`, ""),
			head: func(s *Sources) { s.Carried.ConsoleURL = "https://console.example.test" },
			next: func(s *Sources) { s.Carried.ConsoleURL = "https://console2.example.test" }, widens: true},
		{name: "a console URL where there was none", fields: []string{"Services"}, says: consoleMove("none", `"https://console.example.test"`, ""),
			next: func(s *Sources) { s.Carried.ConsoleURL = "https://console.example.test" }, widens: true},
		{name: "a console URL that is dropped", fields: []string{"Services"},
			says: `the console moves from "https://console.example.test" to none, which devices open to sign a browser in. ` +
				"Your account no longer names a Console, so every session in the Console ends. " +
				"Passkeys work only at the address where they were made, so every passkey must be added again once your account names a Console again.",
			head: func(s *Sources) { s.Carried.ConsoleURL = "https://console.example.test" }},
		{name: "another console URL under a head with a recovery key", fields: []string{"Services"},
			says: consoleMove(`"https://console.example.test"`, `"https://console2.example.test"`, needsRecoveryKey),
			head: func(s *Sources) { s.AdminKeys, s.Carried.ConsoleURL = withRecovery, "https://console.example.test" },
			next: func(s *Sources) { s.AdminKeys, s.Carried.ConsoleURL = withRecovery, "https://console2.example.test" }, widens: true},
		{name: "a console URL where there was none under a head with a recovery key", fields: []string{"Services"},
			says: consoleMove("none", `"https://console.example.test"`, needsRecoveryKey),
			head: func(s *Sources) { s.AdminKeys = withRecovery },
			next: func(s *Sources) { s.AdminKeys, s.Carried.ConsoleURL = withRecovery, "https://console.example.test" }, widens: true},
		{name: "a revoked host key added", fields: []string{"RevokedHostKeys"},
			says: "the host key " + fp(37) + " is revoked, so no device trusts it for any server",
			next: func(s *Sources) { s.Carried.RevokedHostKeys = policydoc.NewList(keyOf(37)) }},
		{name: "a revoked host key dropped", fields: []string{"RevokedHostKeys"},
			says: "the host key " + fp(37) + " is no longer revoked, so devices trust it again, which needs 2 of your admin keys, the head's threshold",
			head: func(s *Sources) { s.Carried.RevokedHostKeys = policydoc.NewList(keyOf(37)) }, widens: true},

		{name: "a longer routine sync time", fields: []string{"RoutineSyncHours"},
			says: "routine access is kept for 48 hours without a verified sync, and the head keeps it for 24 hours",
			file: swap("routine_sync_hours: 24", "routine_sync_hours: 48"), widens: true},
		{name: "no routine sync time", fields: []string{"RoutineSyncHours"},
			says: "routine access is kept for ever without a verified sync, and the head keeps it for 24 hours",
			file: swap("routine_sync_hours: 24\n", ""), widens: true},
		{name: "a shorter routine sync time", fields: []string{"RoutineSyncHours"},
			says: "routine access is kept for 12 hours without a verified sync, and the head keeps it for 24 hours",
			file: swap("routine_sync_hours: 24", "routine_sync_hours: 12")},
		{name: "a new emergency key", fields: []string{"BreakGlass"}, says: "the emergency key " + fp(21),
			file: swap("emergency-1\n", "emergency-1\n  - <k21>\n"), widens: true},

		{name: "a host at another address", fields: []string{"Hosts"},
			says: webHost + `"192.0.2.9" and the tags "web"` + hostTail + noRoles,
			file: swap(web1, web1+"    addrs: [192.0.2.9]\n"), widens: true},
		{name: "a host with a role of its own", fields: []string{"Hosts"},
			says: webHost + ` and the tags "web"` + hostTail + `the roles of its own: the role "deploy" for the account "deploy": groups , root commands "/usr/bin/id -un", commands as other users `,
			file: swap(web1, web1+"    roles:\n      deploy: {account: deploy, sudo: [\"/usr/bin/id -un\"]}\n"), widens: true},
		{name: "another root account", fields: []string{"Hosts"}, says: `db1: root's access goes through the account "recover"`,
			file: swap("root_account: rescue", "root_account: recover"), widens: true},
		{name: "another account for the emergency keys", fields: []string{"Hosts"}, says: `db1: the emergency keys sit on the account "bob"`,
			file: swap("target: ops@db1.example.test", "target: bob@db1.example.test"), widens: true},
		{name: "a new agent that no grant names", fields: []string{"Agents"}, says: `the agent "other" with the key ` + fp(20) + ", from any address",
			file: swap("agents:\n", "agents:\n  other:\n    key: <k20>\n"), widens: true},
		{name: "an agent from more addresses", fields: []string{"Agents"},
			says: `the agent "build-agent" with the key ` + fingerprint(buildAgentKey) + `, from "198.51.100.0/24"`,
			file: swap("from: 192.0.2.0/24", "from: 198.51.100.0/24"), widens: true},
		{name: "another key of an agent that grants name", fields: []string{"Agents"}, says: `db1: a key of agent "build-agent"`,
			file: swap(buildAgentKey, "<k20>"), widens: true},
		{name: "a role that no grant names", fields: []string{"Roles"},
			says: `the role "extra" for the account "extra": groups , root commands "/usr/bin/id -un", commands as other users `,
			file: swap("roles:\n", "roles:\n  extra:\n    account: extra\n    sudo: [\"/usr/bin/id -un\"]\n"), widens: true},
		{name: "a sudo command added to a role", fields: []string{"Roles"}, says: `web1: account "deploy" may run "/usr/bin/systemctl restart nginx" as root`,
			file: swap(sudo, sudoTwo), widens: true},
		{name: "a group added to a role", fields: []string{"Roles"}, says: `web1: account "deploy" in group "adm"`,
			file: swap("groups: [www-data]", "groups: [www-data, adm]"), widens: true},
		{name: "a command as another user added to a role", fields: []string{"Roles"}, says: `db1: account "dba" may run "/usr/bin/pg_dumpall" as "postgres"`,
			file: swap(pgDump, `postgres: ["/usr/bin/pg_dump --schema-only", "/usr/bin/pg_dumpall"]`), widens: true},
		{name: "a root command that differs past 32 bytes", fields: []string{"Roles"},
			says: `web1: account "deploy" may run "/usr/bin/systemctl reload nginx-aaaa2yyy" as root`,
			base: swap(sudo, `sudo: ["/usr/bin/systemctl reload nginx-aaaa1yyy"]`)(readExample(t)),
			file: swap("nginx-aaaa1yyy", "nginx-aaaa2yyy"), widens: true},
		{name: "a sudo list that is a subset of what it was", fields: []string{"Roles"},
			says: `the role "deploy" for the account "deploy": groups "www-data", root commands "/usr/bin/systemctl reload nginx", commands as other users `,
			base: swap(sudo, sudoTwo)(readExample(t)), file: swap(sudoTwo, sudo)},
		{name: "an admin login on a server", fields: []string{"Grants"}, says: `db1: the admin login "dba@db1"`,
			file: swap(build, build+"  - {who: owner, as: dba, on: db1}\n"), widens: true},
		{name: "a routine login on a server", fields: []string{"Agents", "Grants"}, says: `db1: the routine login "dba@db1"`,
			file: func(text string) string {
				return swap(build, build+"  - {who: other, as: dba, on: db1, ttl: 30m}\n")(swap("agents:\n", "agents:\n  other:\n    key: <k20>\n")(text))
			}, widens: true},
		{name: "a login of a server that is bounded to an address", fields: []string{"Grants"},
			says: `db1: the login "deploy@db1" by "routine" with command "" from "192.0.2.0/24"`,
			file: swap(build, build+"  - {who: build-agent, as: deploy, on: db1, ttl: 1h}\n"), widens: true},
		{name: "a new grant", fields: []string{"Grants"},
			says: `the grant to "build-agent" as "dba" on "web1": ttl 1800, command "", approval "", up to 0 s, envelope false, commands `,
			file: swap(build, build+"  - {who: build-agent, as: dba, on: web1, ttl: 30m}\n"), widens: true},
		{name: "a grant that is gone", fields: []string{"Grants"},
			says: `the grant to "build-agent" as "dba" on "db1": ttl 1800, command "", approval "", up to 0 s, envelope false, commands `,
			file: swap(build, "")},
		{name: "a longer ttl of a grant", fields: []string{"Grants"},
			says: `the grant to "build-agent" as "dba" on "db1": ttl 2700, command "", approval "", up to 0 s, envelope false, commands `,
			file: swap("on: db1, ttl: 30m}", "on: db1, ttl: 45m}"), widens: true},
		{name: "a shorter ttl of a grant", fields: []string{"Grants"},
			says: `the grant to "build-agent" as "dba" on "db1": ttl 1200, command "", approval "", up to 0 s, envelope false, commands `,
			file: swap("on: db1, ttl: 30m}", "on: db1, ttl: 20m}")},
		{name: "a command list that is split in 2", fields: []string{"Grants"},
			says: `the grant to "build-agent" as "root" on "tag:web": ttl 900, command "", approval "", up to 0 s, envelope true, commands "/usr/bin/id", "/usr/bin/su"`,
			base: swap(`["/usr/bin/id -un"]`, `["/usr/bin/id /usr/bin/su"]`)(readExample(t)),
			file: swap(`["/usr/bin/id /usr/bin/su"]`, `["/usr/bin/id", "/usr/bin/su"]`), widens: true},
		{name: "a delegate for every agent", fields: []string{"Delegations"}, says: delegate("2027-03-01T00:00:00Z", 3600),
			base: swap("      accounts: [deploy]\n", "      accounts: [deploy]\n      agents: [build-agent]\n")(readExample(t)),
			file: swap("      agents: [build-agent]\n", ""), widens: true},
		{name: "a delegate with a longer certificate lifetime", fields: []string{"Delegations"},
			says: delegate("2027-03-01T00:00:00Z", 7200),
			file: swap("max_ttl: 1h", "max_ttl: 2h"), widens: true},
		{name: "a delegate for more accounts", fields: []string{"Delegations"},
			says: `web1: the delegation "ci": 1 of 1 keys, signing "cert" for the accounts "deploy", "ops" until 2027-03-01T00:00:00Z`,
			file: swap("accounts: [deploy]", "accounts: [deploy, ops]"), widens: true},
		{name: "a delegate that ends earlier", fields: []string{"Delegations"},
			says: delegate("2027-02-01T00:00:00Z", 3600),
			file: swap(ci, "expires: 2027-02-01T00:00:00Z")},
		{name: "a delegate that ends earlier and signs for longer", fields: []string{"Delegations"},
			says: delegate("2027-02-01T00:00:00Z", 7200),
			file: func(text string) string {
				return swap("max_ttl: 1h", "max_ttl: 2h")(swap(ci, "expires: 2027-02-01T00:00:00Z")(text))
			}, widens: true},
		{name: "a delegate held by a host, added", fields: []string{"Delegations"}, says: hostDelegate("web1", "web1", true), widens: true,
			file: swap("delegations:\n", "delegations:\n"+hostDelegationLine("web1", keyOf(21), "web1", laterExpiry))},
		{name: "a delegate that a host no longer holds", fields: []string{"Delegations"}, says: hostDelegate("web1", "web1", false), widens: true,
			gone: hostDelegate("web1", "web1", true), base: heldByWeb1(), file: swap(", host: web1}", "}")},
		{name: "a delegate that another host holds", fields: []string{"Delegations"}, says: hostDelegate("web1", "db1", true), widens: true,
			gone: hostDelegate("web1", "web1", true), base: heldByWeb1(),
			file: swap("scope: {hosts: [web1], kinds: [cert]}, host: web1}", "scope: {hosts: [db1], kinds: [cert]}, host: db1}")},
	}
	covered := map[string]bool{}
	for _, tc := range tests {
		for _, f := range tc.fields {
			covered[f] = true
		}
		t.Run(tc.name, func(t *testing.T) {
			base := cmp.Or(tc.base, readExample(t))
			_, head := compileFile(t, base, tc.head)
			text := base
			if tc.file != nil {
				text = tc.file(base)
			}
			_, next := compileFile(t, text, tc.next)
			changes, err := Diff(head, next)
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) {
					t.Fatalf("Diff = %v, %v, want a refusal that says %q", changes, err, tc.refusal)
				}
				return
			}
			if err != nil {
				t.Fatalf("Diff: %v", err)
			}
			var line *Change
			for i, c := range changes {
				if tc.says != "" && c.Words == tc.says {
					line = &changes[i]
				}
				if c.Widens && !tc.widens {
					t.Errorf("%q is marked as a widening, and the row says that nothing widens", c)
				}
			}
			if tc.gone != "" && !slices.ContainsFunc(changes, func(c Change) bool { return c.Gone && c.Words == tc.gone }) {
				t.Errorf("no dropped line is %q in %q", tc.gone, changes)
			}
			switch {
			case tc.says == "" && len(changes) > 0:
				t.Errorf("the diff has %q, want no line for a change of the chain fields", changes)
			case tc.says != "" && line == nil:
				t.Errorf("no line is %q in %q", tc.says, changes)
			case line != nil && line.Widens != tc.widens:
				t.Errorf("%q has widens = %v, want %v", line, line.Widens, tc.widens)
			}
		})
	}
	t.Run("every field of the policy document has a row", func(t *testing.T) {
		for i := range reflect.TypeFor[policydoc.Doc]().NumField() {
			if name := reflect.TypeFor[policydoc.Doc]().Field(i).Name; !covered[name] {
				t.Errorf("no row of the table changes %s, so a change of it may reach the owner unmarked", name)
			}
		}
	})
}

func delegate(until string, ttl int) string {
	return `the delegate "ci": 1 of the keys ` + fingerprint(ciKey) + `, until ` + until + `, signing "cert" on "tag:web" for the accounts "deploy"` +
		`, the agents  and the commands "/usr/local/bin/deploy", up to ` + strconv.Itoa(ttl) + ` s`
}
