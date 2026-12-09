package bundle

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
)

const (
	tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
)

func testSeed(n int) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("tlmaccess bundle test key " + strconv.Itoa(n)))
	return ed25519.NewKeyFromSeed(seed[:])
}

func testKey(n int) string {
	pub, err := ssh.NewPublicKey(testSeed(n).Public())
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " k" + strconv.Itoa(n)
}

func testSyncKey(n int) string {
	s := sshsigtest.P384("tlmaccess bundle test sync key " + strconv.Itoa(n))
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " s" + strconv.Itoa(n)
}

func testECDSAKey() string {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func testFIDOTwin(line string) string { return testFIDOTwinFor(line, "ssh:") }

func testFIDOTwinFor(line, app string) string {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		panic(err)
	}
	point, ok := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		panic("not an ed25519 key")
	}
	str := func(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) } //nolint:gosec // short
	wire := append(append(str([]byte(ssh.KeyAlgoSKED25519)), str(point)...), str([]byte(app))...)
	twin, err := ssh.ParsePublicKey(wire)
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(twin)))
}

func testCert(certType uint32) string {
	pub, err := ssh.NewPublicKey(testSeed(900).Public())
	if err != nil {
		panic(err)
	}
	return testCertFor(pub, certType)
}

func testCertFor(pub ssh.PublicKey, certType uint32) string {
	signer, err := ssh.NewSignerFromKey(testSeed(1))
	if err != nil {
		panic(err)
	}
	c := &ssh.Certificate{Key: pub, CertType: certType, KeyId: "s2", ValidPrincipals: []string{"s2"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c)))
}

func ents[V any](pairs ...Entry[V]) Entries[V] {
	e, err := NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func put[V any](e Entries[V], name string, v V) Entries[V] {
	var pairs []Entry[V]
	for i := range e.Len() {
		if p := e.At(i); p.Name != name {
			pairs = append(pairs, p)
		}
	}
	return ents(append(pairs, Entry[V]{Name: name, Value: v})...)
}

func baseGrants() Grants {
	return Grants{
		Tenant: tenantA, Server: "s2", Version: 2, Previous: "sha256:" + strings.Repeat("0", 64), Expires: 2_000_000_000,
		AdminKeys: NewList(testKey(1), testKey(2)), AdminThreshold: 2,
		ReadKeys:     NewList(testKey(3)),
		Agents:       ents(Entry[Agent]{Name: "agent-m", Value: Agent{Keys: NewList(testKey(4))}}),
		RoutineCA:    testKey(5),
		NarrowingKey: testKey(6),
		SyncKeys:     NewList(testSyncKey(7)), RoutineSyncHours: 24,
		Delegations: ents(Entry[Delegation]{Name: "ci", Value: Delegation{
			Keys: NewList(testKey(8), testKey(9)), Quorum: 2, Expires: 4_000_000_000,
			Scope: DelegationScope{
				Hosts: NewList("s2"), Kinds: NewList("cert", "policy"), Accounts: NewList("deploy"),
			},
		}}),
		Accounts: ents(
			Entry[Account]{Name: "deploy", Value: Account{
				RoutinePrincipals: NewList("deploy@s2"),
				Bounded:           NewList(Line{CA: "ci", Principal: "deploy@s2", Command: "/usr/local/bin/deploy", From: "192.0.2.0/24"}),
				Delegated:         ents(Entry[List[string]]{Name: "ci", Value: NewList("ci-job@s2")}),
			}},
			Entry[Account]{Name: "logs", Value: Account{RoutinePrincipals: NewList("logs@s2")}},
			Entry[Account]{Name: "ops", Value: Account{AdminPrincipals: NewList("ops@s2")}},
			Entry[Account]{Name: "root", Value: Account{AdminPrincipals: NewList("root@s2")}},
		),
		Roles: ents(
			Entry[AccessRole]{Name: "deploy", Value: AccessRole{Account: "deploy", SudoAs: ents(Entry[List[string]]{Name: "www", Value: NewList("/usr/bin/nginx -s reload")})}},
			Entry[AccessRole]{Name: "logs", Value: AccessRole{Account: "logs", Groups: NewList("systemd-journal")}},
			Entry[AccessRole]{Name: "ops", Value: AccessRole{Account: "ops", Sudo: NewList("/usr/bin/systemctl restart caddy")}},
		),
		BreakGlass: NewList(testKey(10)),
	}
}

func grantsBytes(t testing.TB, g Grants) []byte {
	t.Helper()
	raw, err := canon.Encode(&g)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func parseGrants(t testing.TB, g Grants) error {
	t.Helper()
	_, err := ParseDraft(KindGrants, grantsBytes(t, g))
	return err
}

func TestNewGrantsDraftReturnsTheBytesParseDraftReads(t *testing.T) {
	bad := baseGrants()
	bad.Server = "S 2"
	for _, row := range []struct {
		name string
		in   Grants
		want error
	}{
		{"a document that breaks no rule", baseGrants(), nil},
		{"a document that Parse would refuse", bad, ErrName},
	} {
		t.Run(row.name, func(t *testing.T) {
			d, raw, err := NewGrantsDraft(row.in)
			if !errors.Is(err, row.want) {
				t.Fatalf("NewGrantsDraft = %v; want %v", err, row.want)
			}
			if err != nil {
				return
			}
			got, ok := d.DraftGrants()
			if !ok || d.DraftKind() != KindGrants || !reflect.DeepEqual(got, row.in) {
				t.Errorf("the draft is %v, %v; want the document it was built from, of kind grants", ok, d.DraftKind())
			}
			if want := grantsBytes(t, row.in); string(raw) != string(want) {
				t.Errorf("the bytes are not the canonical encoding of the document")
			}
		})
	}
}

func TestParseAcceptsALegalGrantsDocument(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*Grants)
	}{
		{"the base document", func(*Grants) {}},
		{"a host certificate", func(g *Grants) { g.HostCert = testCert(ssh.HostCert) }},
		{"a host certificate to keep", func(g *Grants) { g.HostCertKeep = true }},
		{"a customer-run CA with routine principals on an account that has sudo", func(g *Grants) {
			g.RoutineCAOperator = names.OperatorCustomer
			g.Accounts = put(g.Accounts, "ops", Account{RoutinePrincipals: NewList("ops@s2")})
		}},
		{"a vendor-run CA with a bounded line of the routine CA on an account that does not reach root", func(g *Grants) {
			g.Accounts = put(g.Accounts, "logs", Account{Bounded: NewList(Line{CA: "routine", Principal: "logs@s2", Command: "/usr/bin/journalctl", From: "192.0.2.0/24"})})
		}},
		{"a customer-run CA with an envelope's line on root that forces a command", func(g *Grants) {
			g.RoutineCAOperator = names.OperatorCustomer
			g.Accounts = put(g.Accounts, "root", Account{Bounded: NewList(Line{CA: "routine", Principal: "root@s2", Command: "/usr/bin/id"})})
		}},
		{"a root account and a break-glass account", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner" }},
		{"Tilism Access's root account as the root account, with the owner's admin principal on it", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = names.TilismRootAccount, "owner"
			g.Accounts = put(g.Accounts, names.TilismRootAccount, Account{AdminPrincipals: NewList(names.TilismRootAccount + "@s2")})
		}},
		{"a delegation that signs certificates only, with the root accounts and an account that has sudo in its scope", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
			g.Delegations = put(g.Delegations, "certs", Delegation{
				Keys: NewList(testKey(30)), Quorum: 1, Expires: 4_000_000_000,
				Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("cert"), Accounts: NewList("tlmroot", names.TilismRootAccount, "ops", "root")},
			})
			g.Accounts = put(g.Accounts, "tlmroot", Account{Bounded: NewList(Line{CA: "certs", Principal: "tlmroot@s2", Command: "/usr/bin/id"})})
		}},
		{"a threshold equal to the 15 signatures that fit", func(g *Grants) {
			var keys []string
			for i := range 16 {
				keys = append(keys, testKey(100+i))
			}
			g.AdminKeys, g.AdminThreshold = NewList(keys...), 15
		}},
		{"a sudo command with arguments", func(g *Grants) {
			g.Roles = put(g.Roles, "ops", AccessRole{Account: "ops", Sudo: NewList("/usr/bin/systemctl restart caddy", "/usr/local/bin/backup --full")})
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := baseGrants()
			row.edit(&g)
			if err := parseGrants(t, g); err != nil {
				t.Fatalf("ParseDraft = %v", err)
			}
		})
	}
}

func TestParseRefusesAGrantsDocumentThatBreaksARule(t *testing.T) {
	rootRoles := func(g *Grants, r AccessRole) { g.Roles = put(g.Roles, "ops", r) }
	for _, row := range []struct {
		name string
		edit func(*Grants)
		want error
		via  string
	}{
		{"a server that is not a host name", func(g *Grants) { g.Server = "-o" }, ErrName, "server"},
		{"a server with an upper-case letter", func(g *Grants) { g.Server = "Web1" }, ErrName, "server"},
		{"an expiry before 1970", func(g *Grants) { g.Expires = -1 }, ErrInvalid, "expires"},
		{"a confirm_by before 1970", func(g *Grants) { g.ConfirmBy = -1 }, ErrInvalid, "confirm_by"},
		{"a previous that is not a sha256 hash", func(g *Grants) { g.Previous = "sha256:00" }, ErrInvalid, "previous"},

		{"an admin key that is not a key", func(g *Grants) { g.AdminKeys = NewList("junk", testKey(2)) }, ErrKey, "not a public key"},
		{"an admin key with options", func(g *Grants) { g.AdminKeys = NewList("no-pty "+testKey(1), testKey(2)) }, ErrKey, "has options"},
		{"an admin key that is a certificate", func(g *Grants) { g.AdminKeys = NewList(testCert(ssh.UserCert), testKey(2)) }, ErrKey, "is a certificate"},
		{"a second key on a second line", func(g *Grants) { g.AdminKeys = NewList(testKey(1)+"\n"+testKey(11), testKey(2)) }, ErrKey, "text after the key"},
		{"a line break before the key, which the parser skips as junk", func(g *Grants) { g.AdminKeys = NewList("junk\n"+testKey(1), testKey(2)) }, ErrKey, "printable ASCII"},
		{"a C1 control character in the comment of a key", func(g *Grants) { g.AdminKeys = NewList(testKey(1)+"\u009b2J", testKey(2)) }, ErrKey, "printable ASCII"},
		{"a quote in the comment of a key", func(g *Grants) { g.AdminKeys = NewList(testKey(1)+` a"b`, testKey(2)) }, ErrKey, "or a comma"},
		{"a recovery key that is no admin key", func(g *Grants) { g.RecoveryKeys = NewList(testKey(9)) }, ErrInvalid, "not 1 of the admin keys"},
		{"a recovery key named twice", func(g *Grants) { g.RecoveryKeys = NewList(testKey(1), testKey(1)) }, ErrKey, "repeats an earlier recovery key"},
		{"a comma in the comment of a key", func(g *Grants) { g.AdminKeys = NewList(testKey(1)+" a,b", testKey(2)) }, ErrKey, "or a comma"},
		{"an admin key line over 1 KiB", func(g *Grants) { g.AdminKeys = NewList(testKey(1)+strings.Repeat("c", 1100), testKey(2)) }, ErrKey, "over the"},
		{"a sync key of another type", func(g *Grants) { g.SyncKeys = NewList(testECDSAKey()) }, ErrKey, "sync key is"},
		{"an admin key that is also a read key", func(g *Grants) { g.ReadKeys = NewList(testKey(1)) }, ErrKey, "read_keys[0]"},
		{"an admin key that is also an agent's key", func(g *Grants) {
			g.Agents = ents(Entry[Agent]{Name: "agent-m", Value: Agent{Keys: NewList(testKey(1))}})
		}, ErrKey, "agents["},
		{"an admin key that is also the routine CA", func(g *Grants) { g.RoutineCA = testKey(1) }, ErrKey, "routine_ca"},
		{"an admin key that is also the narrowing key", func(g *Grants) { g.NarrowingKey = testKey(1) }, ErrKey, "narrowing_key"},
		{"an admin key that is also a sync key", func(g *Grants) { g.SyncKeys = NewList(testKey(1)) }, ErrKey, "sync_keys[0]"},
		{"an admin key that is also a delegate's key", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Keys = NewList(testKey(1), testKey(9))
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrKey, "delegations["},
		{"an admin key that is also a break-glass key", func(g *Grants) { g.BreakGlass = NewList(testKey(1)) }, ErrKey, "break_glass[0]"},
		{"an admin key that is also a read key as its FIDO twin", func(g *Grants) { g.ReadKeys = NewList(testFIDOTwin(testKey(1))) }, ErrKey, "1 role"},
		{"the same key as a comment-less copy of an admin key", func(g *Grants) {
			g.ReadKeys = NewList(strings.SplitN(testKey(1), " k", 2)[0])
		}, ErrKey, "1 role"},
		{"a host certificate that is a key", func(g *Grants) { g.HostCert = testKey(1) }, ErrKey, "host certificate"},
		{"a host certificate for an RSA key of 1,024 bits", func(g *Grants) {
			n := new(big.Int).Lsh(big.NewInt(1), 1023)
			small, err := ssh.NewPublicKey(&rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 65537})
			if err != nil {
				t.Fatal(err)
			}
			g.HostCert = testCertFor(small, ssh.HostCert)
		}, ErrKey, "1024 bits"},
		{"a host certificate with 2 spaces between its fields", func(g *Grants) { g.HostCert = strings.Replace(testCert(ssh.HostCert), " ", "  ", 1) }, ErrKey, "is not spelled"},
		{"a host certificate with options", func(g *Grants) { g.HostCert = "no-pty " + testCert(ssh.HostCert) }, ErrKey, "host certificate"},
		{"a host certificate and a second certificate on a second line", func(g *Grants) { g.HostCert = testCert(ssh.HostCert) + "\n" + testCert(ssh.HostCert) }, ErrKey, "not 1 host certificate"},
		{"a host certificate with a control character in its comment", func(g *Grants) { g.HostCert = testCert(ssh.HostCert) + " c\x01" }, ErrKey, "printable ASCII"},
		{"a host certificate and host_cert_keep together", func(g *Grants) { g.HostCert, g.HostCertKeep = testCert(ssh.HostCert), true }, ErrInvalid, "host_cert_keep"},

		{"a threshold of 0", func(g *Grants) { g.AdminThreshold = 0 }, ErrInvalid, "admin_threshold"},
		{"a threshold over the number of admin keys", func(g *Grants) { g.AdminThreshold = 3 }, ErrInvalid, "admin_threshold"},
		{"a threshold of 16, which 16 signatures cannot meet beside a 16th key", func(g *Grants) {
			var keys []string
			for i := range 16 {
				keys = append(keys, testKey(100+i))
			}
			g.AdminKeys, g.AdminThreshold = NewList(keys...), 16
		}, ErrInvalid, "admin_threshold"},
		{"routine_sync_hours over a year", func(g *Grants) { g.RoutineSyncHours = 24*366 + 1 }, ErrInvalid, "over a year"},
		{"routine_sync_hours with no sync key", func(g *Grants) { g.SyncKeys = List[string]{} }, ErrInvalid, "needs sync keys"},
		{"routine_ca_operator written as vendor, which is the absent value", func(g *Grants) { g.RoutineCAOperator = "vendor" }, ErrInvalid, "routine_ca_operator"},

		{"a break-glass account with no root account", func(g *Grants) { g.BreakGlassAccount = "owner" }, ErrInvalid, "without root_account"},
		{"break-glass keys on a host with a root account and no break-glass account", func(g *Grants) { g.RootAccount = "tlmroot" }, ErrInvalid, "need break_glass_account"},
		{"a break-glass account that is the root account", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "tlmroot", "tlmroot" }, ErrInvalid, "break_glass_account is the root account"},
		{"a root account named root", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "root", "owner" }, ErrInvalid, "is root"},
		{"a root account with a routine principal", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
			g.Accounts = put(g.Accounts, "tlmroot", Account{RoutinePrincipals: NewList("tlmroot@s2")})
		}, ErrInvalid, "takes certificates from an admin or delegate key only"},
		{"a break-glass account with a bounded line of the routine CA", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
			g.RoutineCAOperator = names.OperatorCustomer
			g.Accounts = put(g.Accounts, "owner", Account{Bounded: NewList(Line{CA: "routine", Principal: "owner@s2"})})
		}, ErrInvalid, "bounded line of the routine CA"},

		{"an agent named toor", func(g *Grants) { g.Agents = ents(Entry[Agent]{Name: "toor", Value: Agent{Keys: NewList(testKey(4))}}) }, ErrName, "agent name"},
		{"an account name in upper case", func(g *Grants) { g.Accounts = put(g.Accounts, "Deploy", Account{}) }, ErrName, "account name"},
		{"an account named toor", func(g *Grants) { g.Accounts = put(g.Accounts, "toor", Account{}) }, ErrName, "account name"},
		{"an admin principal for toor", func(g *Grants) {
			g.Accounts = put(g.Accounts, "ops", Account{AdminPrincipals: NewList("toor@s2")})
		}, ErrName, "admin principal"},
		{"an admin principal whose host ssh reads as an address", func(g *Grants) {
			g.Accounts = put(g.Accounts, "ops", Account{AdminPrincipals: NewList("ops@10.0.5")})
		}, ErrName, "admin principal"},
		{"a routine principal for toor", func(g *Grants) {
			g.Accounts = put(g.Accounts, "logs", Account{RoutinePrincipals: NewList("toor@s2")})
		}, ErrName, "routine principal"},
		{"a routine principal when the document has no routine CA", func(g *Grants) {
			g.RoutineCA, g.RoutineCAOperator = "", names.OperatorCustomer
		}, ErrInvalid, "a routine principal, and the document has no routine CA"},
		{"a delegated principal for toor", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("toor@s2")})})
		}, ErrName, "delegated principal"},
		{"a delegated principal when the document has no routine CA", func(g *Grants) {
			g.RoutineCA, g.RoutineCAOperator = "", names.OperatorCustomer
			g.Accounts = put(g.Accounts, "logs", Account{})
			g.Accounts = put(g.Accounts, "deploy", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("deploy@s2")})})
		}, ErrInvalid, "a delegated principal, and the document has no routine CA"},
		{"a bounded line principal for toor", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Bounded: NewList(Line{CA: "ci", Principal: "toor@s2"})})
		}, ErrName, "bounded line principal"},
		{"a role named toor", func(g *Grants) { g.Roles = put(g.Roles, "toor", AccessRole{Account: "logs"}) }, ErrName, "role name"},
		{"a role whose account is toor", func(g *Grants) { g.Roles = put(g.Roles, "logs", AccessRole{Account: "toor"}) }, ErrName, "role account"},
		{"a role group that is toor", func(g *Grants) { g.Roles = put(g.Roles, "logs", AccessRole{Account: "logs", Groups: NewList("toor")}) }, ErrName, "role group"},
		{"a run-as user that is toor", func(g *Grants) {
			g.Roles = put(g.Roles, "logs", AccessRole{Account: "logs", SudoAs: ents(Entry[List[string]]{Name: "toor", Value: NewList("/usr/bin/id")})})
		}, ErrName, "run-as user"},
		{"a delegation named toor", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			g.Delegations = put(Entries[Delegation]{}, "toor", d)
		}, ErrName, "delegation ID"},
		{"a delegation account that is toor", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Accounts = NewList("toor")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrName, "delegation account"},
		{"a root account that is toor", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "toor", "owner" }, ErrName, "root_account"},
		{"a break-glass account that is toor", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "tlmroot", "toor" }, ErrName, "break_glass_account"},

		{"an agent named tlmaccess-root", func(g *Grants) {
			g.Agents = ents(Entry[Agent]{Name: names.TilismRootAccount, Value: Agent{Keys: NewList(testKey(4))}})
		}, ErrName, "agent name"},
		{"a role whose account is tlmaccess-root", func(g *Grants) {
			g.Roles = put(g.Roles, "logs", AccessRole{Account: names.TilismRootAccount})
		}, ErrName, "role account"},
		{"a run-as user that is tlmaccess-root", func(g *Grants) {
			g.Roles = put(g.Roles, "logs", AccessRole{Account: "logs", SudoAs: ents(Entry[List[string]]{Name: names.TilismRootAccount, Value: NewList("/usr/bin/id")})})
		}, ErrName, "run-as user"},
		{"a delegation named tlmaccess-root", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			g.Delegations = put(Entries[Delegation]{}, names.TilismRootAccount, d)
		}, ErrName, "delegation ID"},
		{"a break-glass account that is tlmaccess-root", func(g *Grants) { g.RootAccount, g.BreakGlassAccount = "tlmroot", names.TilismRootAccount }, ErrName, "break_glass_account"},
		{"an account of a delegation that signs documents that is tlmaccess-root", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Accounts = NewList(names.TilismRootAccount)
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrName, "delegation account"},

		{"a role whose account is root", func(g *Grants) { g.Roles = put(g.Roles, "logs", AccessRole{Account: "root"}) }, ErrInvalid, "role account"},
		{"a role whose account is the root account", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
			g.Roles = put(g.Roles, "logs", AccessRole{Account: "tlmroot"})
		}, ErrInvalid, "role account"},
		{"a sudo command that is not valid", func(g *Grants) { rootRoles(g, AccessRole{Account: "ops", Sudo: NewList("systemctl restart caddy")}) }, ErrName, "sudo command"},
		{"a run-as command that is not valid", func(g *Grants) {
			rootRoles(g, AccessRole{Account: "ops", SudoAs: ents(Entry[List[string]]{Name: "www", Value: NewList("/usr/bin/*")})})
		}, ErrName, "as \"www\""},
		{"a run-as user that is root", func(g *Grants) {
			rootRoles(g, AccessRole{Account: "ops", SudoAs: ents(Entry[List[string]]{Name: "root", Value: NewList("/usr/bin/id")})})
		}, ErrInvalid, "run-as user"},
		{"a run-as user that is the break-glass account", func(g *Grants) {
			g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
			rootRoles(g, AccessRole{Account: "ops", SudoAs: ents(Entry[List[string]]{Name: "owner", Value: NewList("/usr/bin/id")})})
		}, ErrInvalid, "run-as user"},

		{"a vendor-run CA with a routine principal on root", func(g *Grants) {
			g.Accounts = put(g.Accounts, "root", Account{RoutinePrincipals: NewList("root@s2")})
		}, ErrInvalid, "it is root"},
		{"a vendor-run CA with a bounded line of the routine CA on an account that has sudo", func(g *Grants) {
			g.Accounts = put(g.Accounts, "ops", Account{Bounded: NewList(Line{CA: "routine", Principal: "ops@s2", Command: "/usr/bin/id"})})
		}, ErrInvalid, "the routine CA is run by the vendor"},

		{"a delegation ID that is not in the grammar", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			g.Delegations = put(Entries[Delegation]{}, "Bad", d)
		}, ErrName, "delegation ID"},
		{"a delegation named routine, which is the routine CA's name in a bounded line", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			g.Delegations = put(Entries[Delegation]{}, "routine", d)
		}, ErrName, "delegation ID"},
		{"a quorum of 0", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Quorum = 0
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "quorum"},
		{"a quorum over the number of keys", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Quorum = 3
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "quorum"},
		{"a quorum of 16", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			var keys []string
			for i := range 16 {
				keys = append(keys, testKey(200+i))
			}
			d.Keys, d.Quorum = NewList(keys...), 16
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "quorum"},
		{"a delegation that expires before 1970", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Expires = 0
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "expires"},
		{"a delegation with no hosts", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Hosts = List[string]{}
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "required"},
		{"a delegation with no kinds", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Kinds = List[string]{}
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "required"},
		{"a delegation of a kind that does not exist", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Kinds = NewList("root")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "unknown kind"},
		{"a delegation host that is not a host name", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Hosts = NewList("s2", "..")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrName, "host"},
		{"a policy delegation's account whose role has sudo", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Accounts = NewList("deploy", "ops")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "reaches root, because role \"ops\" has sudo"},

		{"principals under a delegation that is not in the document", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Delegated: ents(Entry[List[string]]{Name: "nobody", Value: NewList("deploy@s2")})})
		}, ErrInvalid, "no delegation of the document"},
		{"principals under a delegation that signs certificates only", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Kinds = NewList("cert")
			g.Delegations = put(g.Delegations, "ci", d)
			g.Accounts = put(g.Accounts, "deploy", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("deploy@s2")})})
		}, ErrInvalid, "does not sign documents"},
		{"principals under a delegation whose scope does not name the server", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Hosts = NewList("s9")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "principals under delegation \"ci\", whose scope does not name the server"},
		{"principals under a delegation whose scope does not name the account", func(g *Grants) {
			g.Accounts = put(g.Accounts, "logs", Account{Delegated: ents(Entry[List[string]]{Name: "ci", Value: NewList("logs@s2")})})
		}, ErrInvalid, "does not name the account"},

		{"a bounded line whose principal is not account@host", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Bounded: NewList(Line{CA: "ci", Principal: "deploy"})})
		}, ErrName, "bounded line principal"},
		{"a bounded line with a quote in its command", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Bounded: NewList(Line{CA: "ci", Principal: "deploy@s2", Command: `/bin/x "y"`})})
		}, ErrName, "command"},
		{"a bounded line with a non-ASCII command", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Bounded: NewList(Line{CA: "ci", Principal: "deploy@s2", Command: "/bin/é"})})
		}, ErrName, "command"},
		{"a bounded line with an address that is not an address", func(g *Grants) {
			g.Accounts = put(g.Accounts, "deploy", Account{Bounded: NewList(Line{CA: "ci", Principal: "deploy@s2", From: "any host"})})
		}, ErrName, "from"},
		{"a bounded line of the routine CA when the document has none", func(g *Grants) {
			g.RoutineCA, g.RoutineCAOperator = "", names.OperatorCustomer
			g.Accounts = put(g.Accounts, "logs", Account{Bounded: NewList(Line{CA: "routine", Principal: "logs@s2"})})
			g.Accounts = put(g.Accounts, "deploy", Account{})
		}, ErrInvalid, "has none"},
		{"a customer-run CA with an envelope's line on root that forces no command", func(g *Grants) {
			g.RoutineCAOperator = names.OperatorCustomer
			g.Accounts = put(g.Accounts, "root", Account{Bounded: NewList(Line{CA: "routine", Principal: "root@s2"})})
		}, ErrInvalid, "routine CA has no command"},
		{"a bounded line of a delegation on an account outside its scope", func(g *Grants) {
			g.Accounts = put(g.Accounts, "logs", Account{Bounded: NewList(Line{CA: "ci", Principal: "logs@s2"})})
		}, ErrInvalid, "does not name the account"},
		{"a bounded line of a delegation on a server outside its scope", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Hosts = NewList("s9")
			g.Delegations = put(g.Delegations, "ci", d)
			a := mustAccount(g, "deploy")
			a.Delegated = Entries[List[string]]{}
			g.Accounts = put(g.Accounts, "deploy", a)
		}, ErrInvalid, "a bounded line names \"ci\", whose scope does not name the server"},
		{"a delegation's bounded line with no command on an account that reaches root", func(g *Grants) {
			g.Delegations = put(g.Delegations, "certs", Delegation{
				Keys: NewList(testKey(30)), Quorum: 1, Expires: 4_000_000_000,
				Scope: DelegationScope{Hosts: NewList("s2"), Kinds: NewList("cert"), Accounts: NewList("root")},
			})
			g.Accounts = put(g.Accounts, "root", Account{Bounded: NewList(Line{CA: "certs", Principal: "root@s2"})})
		}, ErrInvalid, "has no command, and the account reaches root"},
		{"a bounded line of a delegation that signs documents only", func(g *Grants) {
			d, _ := g.Delegations.Get("ci")
			d.Scope.Kinds = NewList("policy")
			g.Delegations = put(g.Delegations, "ci", d)
		}, ErrInvalid, "no delegation that signs certificates"},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := baseGrants()
			row.edit(&g)
			err := parseGrants(t, g)
			if !errors.Is(err, row.want) || err == nil || !strings.Contains(err.Error(), row.via) {
				t.Fatalf("ParseDraft = %v; want %v, with %q", err, row.want, row.via)
			}
		})
	}
}

func TestSudoCommandsAreLiteralAbsolutePaths(t *testing.T) {
	// refused is written out here and not read from validate.go, so a change to that list shows as a difference.
	const refused = ",:=\\*?[]!(){}#$\"'`;&|<>"
	for b := range 256 {
		c := "/usr/bin/x a" + string([]byte{byte(b)}) + "b"
		printableByte := b >= 0x20 && b <= 0x7e
		want := printableByte && !strings.ContainsRune(refused, rune(b))
		if got := ValidCommand(c); got != want {
			t.Errorf("byte %#02x in %q: accepted = %v, want %v", b, c, got, want)
		}
	}
	for _, row := range []struct {
		name string
		in   string
		ok   bool
	}{
		{"a command with arguments", "/usr/bin/systemctl restart caddy", true},
		{"a command with no arguments, which means none are allowed", "/usr/local/bin/backup", true},
		{"a relative path", "usr/bin/id", false},
		{"ALL", "ALL", false},
		{"a path that is not clean", "/usr/../bin/id", false},
		{"the root directory", "/", false},
		{"a directory spec", "/usr/bin/", false},
		{"2 spaces between arguments", "/usr/bin/id  -u", false},
		{"a trailing space", "/usr/bin/id ", false},
		{"an empty command", "", false},
		{"a non-ASCII character", "/usr/bin/id é", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := ValidCommand(row.in); got != row.ok {
				t.Errorf("%q: got %v, want %v", row.in, got, row.ok)
			}
		})
	}
}

func TestReservedNamesAreEveryNameTheHostServiceOwns(t *testing.T) {
	for _, name := range []string{"toor", "tlmaccess-probe", "tilism-access", "_tilism-access", "sync", "shutdown", "halt", "operator"} {
		t.Run(name, func(t *testing.T) {
			g := baseGrants()
			g.Accounts = put(g.Accounts, name, Account{})
			if err := parseGrants(t, g); !errors.Is(err, ErrName) || !strings.Contains(err.Error(), "reserved") {
				t.Errorf("ParseDraft = %v; want ErrName, reserved", err)
			}
		})
	}
}

func TestBundleRootReachingReadsTheGrantsDocumentIntoTheWalk(t *testing.T) {
	role := func(account string, sudo bool, runAs ...string) AccessRole {
		r := AccessRole{Account: account}
		if sudo {
			r.Sudo = NewList("/usr/bin/id")
		}
		var pairs []Entry[List[string]]
		for _, u := range runAs {
			pairs = append(pairs, Entry[List[string]]{Name: u, Value: NewList("/usr/bin/id")})
		}
		r.SudoAs = ents(pairs...)
		return r
	}
	for _, row := range []struct {
		name string
		g    Grants
		want []string
		not  []string
	}{
		{"the root account and the break-glass account", Grants{RootAccount: "r", BreakGlassAccount: "b"}, []string{"r", "b"}, nil},
		{"an account with sudo", Grants{Roles: ents(Entry[AccessRole]{Name: "x", Value: role("a", true)})}, []string{"a"}, nil},
		{"an account that runs commands as one with sudo", Grants{Roles: ents(
			Entry[AccessRole]{Name: "x", Value: role("a", true)}, Entry[AccessRole]{Name: "y", Value: role("b", false, "a")})}, []string{"a", "b"}, nil},
		{"a run-as list with no command, which is no edge", Grants{Roles: ents(
			Entry[AccessRole]{Name: "x", Value: AccessRole{Account: "a", SudoAs: ents(Entry[List[string]]{Name: "root", Value: NewList[string]()})}})},
			nil, []string{"a"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := rootReaching(&row.g)
			for _, a := range append([]string{"root", "toor"}, row.want...) {
				if _, ok := got[a]; !ok {
					t.Errorf("%q does not reach root", a)
				}
			}
			for _, a := range row.not {
				if _, ok := got[a]; ok {
					t.Errorf("%q reaches root", a)
				}
			}
		})
	}
}

func TestObjectsHoldNothingThatACopyCanWriteThrough(t *testing.T) {
	for name, ty := range map[string]reflect.Type{"Grants": reflect.TypeFor[Grants](), "Revocation": reflect.TypeFor[Revocation]()} {
		for _, shared := range canon.Shared(name, ty) {
			t.Errorf("%s, which a copy of the object shares with the original", shared)
		}
	}
}

func TestEveryListAndObjectOfAnObjectHasACap(t *testing.T) {
	for name, ty := range map[string]reflect.Type{"grants": reflect.TypeFor[Grants](), "revocation": reflect.TypeFor[Revocation]()} {
		for path, n := range canon.Caps(ty) {
			if n == 0 {
				t.Errorf("%s%s has no cap", name, path)
			}
		}
	}
}

func TestARoleHasNoEditField(t *testing.T) {
	raw := strings.Replace(string(grantsBytes(t, baseGrants())), `"groups":["systemd-journal"]`, `"edit":[],"groups":["systemd-journal"]`, 1)
	if _, err := ParseDraft(KindGrants, []byte(raw)); !errors.Is(err, ErrUnknownField) {
		t.Errorf("ParseDraft = %v; want ErrUnknownField", err)
	}
}

func TestADelegationScopeHasNoFieldThatOnlyThePolicyDefines(t *testing.T) {
	const scope = `"hosts":["s2"],"kinds":["cert","policy"]`
	for _, row := range []struct{ name, with string }{
		{"agents", `"agents":["agent-m"],` + scope},
		{"commands", `"commands":["/usr/local/bin/deploy"],` + scope},
		{"max_ttl", scope + `,"max_ttl":3600`},
	} {
		t.Run(row.name, func(t *testing.T) {
			raw := strings.Replace(string(grantsBytes(t, baseGrants())), scope, row.with, 1)
			if _, err := ParseDraft(KindGrants, []byte(raw)); !errors.Is(err, ErrUnknownField) {
				t.Errorf("ParseDraft = %v; want ErrUnknownField", err)
			}
		})
	}
}

func TestParseDraftRefusesAnOwnerFieldCountedPastItsCap(t *testing.T) {
	g := baseGrants()
	var pairs []Entry[List[string]]
	for i := range 17 {
		pairs = append(pairs, Entry[List[string]]{Name: fmt.Sprintf("u%02d", i), Value: NewList("/usr/bin/id")})
	}
	g.Roles = put(g.Roles, "logs", AccessRole{Account: "logs", SudoAs: ents(pairs...)})
	if err := parseGrants(t, g); !errors.Is(err, ErrLimit) {
		t.Errorf("ParseDraft = %v; want ErrLimit", err)
	}
}
