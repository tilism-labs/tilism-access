package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func basePolicy(m *docMaterial) policydoc.Doc {
	return policydoc.Doc{
		Tenant: tenantID, Version: 1, Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: m.key("ed25519"), Label: "laptop", Kind: "se"},
			policydoc.AdminKey{Key: m.key("ecdsa-p256"), Label: "phone", Kind: "software"},
			policydoc.AdminKey{Key: seedKey(3), Label: "backup-1", Kind: "sk"},
		),
		AdminThreshold: 2,
		ReadKeys:       policydoc.NewList(policydoc.ReadKey{Key: seedP384Key(1), Device: "phone"}),

		RoutineCA: seedKey(5), RoutineCAOperator: names.OperatorCustomer, CAHost: policydoc.CAHost{Name: "ca.example.test", RelayKey: seedKey(6)},
		NarrowingKey: m.key("ecdsa-p521"), SyncKeys: policydoc.NewList(seedP384Key(8)), RoutineSyncHours: 24, BreakGlass: policydoc.NewList(seedKey(9)),

		Hosts: ents(
			canon.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{
				Names: policydoc.NewList("s1-alias"), Addrs: policydoc.NewList("192.0.2.10", "2001:db8::10"), Port: 2222, Tags: policydoc.NewList("web"),
				Target: "aaraj@s1.example.test", Strict: true, Sudo: true,
				Roles: ents(canon.Entry[policydoc.Role]{Name: "logs", Value: policydoc.Role{Account: "logs", Groups: policydoc.NewList("adm")}}),
			}},
			canon.Entry[policydoc.Host]{Name: "s2", Value: policydoc.Host{Addrs: policydoc.NewList("192.0.2.11"), Tags: policydoc.NewList("db", "web"), RootAccount: "admin", Target: "aaraj@s2.example.test"}},
		),
		Agents: ents(
			canon.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: m.key("rsa-2048"), From: "192.0.2.4/31,198.51.100.7"}},
			canon.Entry[policydoc.Agent]{Name: "agent-n", Value: policydoc.Agent{Key: seedKey(11)}},
		),
		Roles: ents(
			canon.Entry[policydoc.Role]{Name: "logs", Value: policydoc.Role{Account: "logs", Groups: policydoc.NewList("systemd-journal")}},
			canon.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy", Sudo: policydoc.NewList("/usr/bin/systemctl restart caddy"),
				SudoAs: ents(canon.Entry[policydoc.List[string]]{Name: "postgres", Value: policydoc.NewList("/usr/bin/psql")})}},
		),
		Grants: policydoc.NewList(
			policydoc.Grant{Who: "owner", As: "deploy", On: "*"},
			policydoc.Grant{Who: "agent-m", As: "logs", On: "tag:web", TTL: 1800, Command: "/usr/bin/journalctl"},
			policydoc.Grant{Who: "agent-m", As: "root", On: "tag:db", Approval: "required", Max: 1800},
			policydoc.Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/id")},
		),
		Delegations: ents(canon.Entry[policydoc.Delegation]{Name: "ops", Value: policydoc.Delegation{
			Keys: policydoc.NewList(m.key("ecdsa-p384"), seedKey(13)), Quorum: 2, Expires: 1_900_000_000,
			Scope: policydoc.Scope{
				Hosts: policydoc.NewList("tag:web"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"), Agents: policydoc.NewList("agent-m"),
				Commands: policydoc.NewList("/usr/local/bin/deploy"), MaxTTL: 3600,
			},
		}}),
		Services: policydoc.Services{
			CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: "sha256:" + strings.Repeat("a", 64),
			CAURL: "https://ca.example.test:8443", CAPin: "sha256:" + strings.Repeat("b", 64),
		},
	}
}

// rootPEM is a self-signed CA certificate made from a fixed seed, so it is the same on every run.
func rootPEM() (pemText, pin string, err error) {
	seed := sha256.Sum256([]byte("tlmaccess testvectors root"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tlmaccess testvectors root"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), svc.CAPin(der).String(), nil
}

func policy(edit func(*docMaterial, *policydoc.Doc) error) func(*docMaterial) ([]byte, error) {
	return func(m *docMaterial) ([]byte, error) {
		d := basePolicy(m)
		if edit != nil {
			if err := edit(m, &d); err != nil {
				return nil, err
			}
		}
		return encode(&d)
	}
}

func webDelegation(key string) policydoc.Delegation {
	return policydoc.Delegation{
		Host: "s1", Keys: policydoc.NewList(key), Quorum: 1, Expires: 1_900_000_000,
		Scope: policydoc.Scope{
			Hosts: policydoc.NewList("s1"), Kinds: policydoc.NewList("cert"), Accounts: policydoc.NewList("deploy"),
		},
	}
}

// hostDelegation builds the base document with the delegation web1 after edit has changed it. Neither seedKey(14) nor
// seedKey(15) is a key of the base document.
func hostDelegation(edit func(d *policydoc.Doc, web1 *policydoc.Delegation)) func(*docMaterial) ([]byte, error) {
	return policy(func(_ *docMaterial, d *policydoc.Doc) error {
		web1 := webDelegation(seedKey(14))
		if edit != nil {
			edit(d, &web1)
		}
		d.Delegations = put(d.Delegations, "web1", web1)
		return nil
	})
}

// s1Target is the base policy with target as the target of host s1, which has no root account, so that the target's
// grammar is the only rule the change can break.
func s1Target(target string) func(*docMaterial) ([]byte, error) {
	return policy(func(_ *docMaterial, d *policydoc.Doc) error {
		setTarget(d, "s1", target)
		return nil
	})
}

func addressTargets() func(*docMaterial) ([]byte, error) {
	return policy(func(_ *docMaterial, d *policydoc.Doc) error {
		setTarget(d, "s1", "_svc@2001:db8::5")
		setTarget(d, "s2", "aaraj@192.0.2.11")
		return nil
	})
}

func setTarget(d *policydoc.Doc, name, target string) {
	h, _ := d.Hosts.Get(name)
	h.Target = target
	d.Hosts = put(d.Hosts, name, h)
}

func policyParse(namespace string, raw []byte) error {
	if namespace != policydoc.Namespace {
		return policydoc.ErrNamespace
	}
	_, err := policydoc.ParseDraft(raw)
	return err
}

func policyFamily() docFamily {
	return docFamily{name: "policydoc", parse: policyParse, rows: func() []docRow {
		const ns = policydoc.Namespace
		base := policy(nil)
		return []docRow{
			{id: "policy-accept-base", signer: "ed25519", ns: ns, build: base},
			{id: "policy-accept-services-with-ca-roots", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				pemText, pin, err := rootPEM()
				d.Services = policydoc.Services{
					CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: pin, CoordinatorRoot: pemText,
					CAURL: "https://ca.example.test:8443", CAPin: pin, CARoot: pemText,
				}
				return err
			})},
			// ecdsa-p256 is phone's admin key in the base document, and a key has 1 role, so the 2 keys trade places.
			{id: "policy-accept-p256-read-key", signer: "ed25519", ns: ns, build: policy(func(m *docMaterial, d *policydoc.Doc) error {
				d.AdminKeys = policydoc.NewList(
					policydoc.AdminKey{Key: m.key("ed25519"), Label: "laptop", Kind: "se"},
					policydoc.AdminKey{Key: m.key("ed25519-other"), Label: "phone", Kind: "software"},
					policydoc.AdminKey{Key: seedKey(3), Label: "backup-1", Kind: "sk"},
				)
				d.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: m.key("ecdsa-p256"), Device: "phone"})
				return nil
			})},

			{id: "policy-accept-second-version", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Version, d.Previous = 2, "sha256:"+strings.Repeat("0", 64)
				return nil
			})},

			{id: "policy-refuse-not-canonical", signer: "ed25519", ns: ns, reason: "NotCanonical", build: mutate(base, withSpace)},
			{id: "policy-refuse-duplicate-key", signer: "ed25519", ns: ns, reason: "DuplicateKey", build: mutate(base, twiceTenant(tenantID))},
			{id: "policy-refuse-unknown-field", signer: "ed25519", ns: ns, reason: "UnknownField", build: mutate(base, withExtra)},
			{id: "policy-refuse-missing-field", signer: "ed25519", ns: ns, reason: "MissingField", build: mutate(base, withoutTenant(tenantID))},
			{id: "policy-refuse-wrong-type", signer: "ed25519", ns: ns, reason: "FieldType", build: mutate(base, versionAsText)},
			{id: "policy-refuse-over-a-cap", signer: "ed25519", ns: ns, reason: "Limit", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.SyncKeys = policydoc.NewList(seedP384Key(31), seedP384Key(32), seedP384Key(33), seedP384Key(34), seedP384Key(35))
				return nil
			})},

			// A coordinator root over the 8,192 bytes that a host's anchor takes: the real root, then spaces. The decoder's
			// cap on a string refuses it before any rule about a root runs.
			{id: "policy-refuse-root-over-cap", signer: "ed25519", ns: ns, reason: "Limit", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				pemText, pin, err := rootPEM()
				d.Services = policydoc.Services{
					CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: pin,
					CoordinatorRoot: pemText + strings.Repeat(" ", 8193-len(pemText)),
				}
				return err
			})},

			{id: "policy-refuse-other-namespace", signer: "ed25519", ns: "tlmaccess-grants", reason: "Namespace", build: base},
			{id: "policy-refuse-bad-tenant", signer: "ed25519", ns: ns, reason: "Name", build: policy(func(_ *docMaterial, d *policydoc.Doc) error { d.Tenant = "a1.example.test"; return nil })},
			{id: "policy-accept-target-address", signer: "ed25519", ns: ns, build: addressTargets()},
			{id: "policy-refuse-target-bracketed-address", signer: "ed25519", ns: ns, reason: "Name", build: s1Target("aaraj@[2001:db8::10]")},
			{id: "policy-refuse-target-zone", signer: "ed25519", ns: ns, reason: "Name", build: s1Target("aaraj@fe80::1%eth0")},
			{id: "policy-refuse-target-port", signer: "ed25519", ns: ns, reason: "Name", build: s1Target("aaraj@s1.example.test:2222")},
			// The reserved CA host name as a host's alias, so that a ca_host of that name never names a server.
			{id: "policy-refuse-host-reserved-ca-name", signer: "ed25519", ns: ns, reason: "Name", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				h, _ := d.Hosts.Get("s2")
				h.Names = policydoc.NewList(names.HostedCAHost)
				d.Hosts = put(d.Hosts, "s2", h)
				return nil
			})},
			// A document that names the hosted CA and a routine grant of 3,601 seconds, 1 over the bound. The base envelope
			// grant is dropped, since that is refused first.
			{id: "policy-refuse-vendor-routine-ttl-over-3600", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.RoutineCAOperator = ""
				d.CAHost.Name = names.HostedCAHost
				d.Grants = policydoc.NewList(
					policydoc.Grant{Who: "owner", As: "deploy", On: "*"},
					policydoc.Grant{Who: "agent-m", As: "logs", On: "tag:web", TTL: policydoc.MaxVendorRoutineTTL + 1, Command: "/usr/bin/journalctl"},
				)
				return nil
			})},
			{id: "policy-refuse-admin-key-twice", signer: "ed25519", ns: ns, reason: "Key", build: policy(func(m *docMaterial, d *policydoc.Doc) error {
				d.AdminKeys = policydoc.NewList(
					policydoc.AdminKey{Key: m.key("ed25519"), Label: "laptop", Kind: "se"},
					policydoc.AdminKey{Key: m.key("ed25519"), Label: "phone", Kind: "software"},
				)
				return nil
			})},
			// A FIDO key is refused as a read key because it signs only with a touch. This one is on a point no other key
			// holds, so the 1-role check does not refuse it first.
			{id: "policy-refuse-sk-ecdsa-read-key", signer: "ed25519", ns: ns, reason: "Key", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				s, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x01)
				if err != nil {
					return err
				}
				d.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))), Device: "phone"})
				return nil
			})},
			{id: "policy-refuse-threshold-0", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error { d.AdminThreshold = 0; return nil })},
			{id: "policy-refuse-5-recovery-keys", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				var keys []policydoc.AdminKey
				for _, k := range d.AdminKeys.All() {
					keys = append(keys, k)
				}
				for i := range bundle.MaxRecoveryKeys + 1 {
					keys = append(keys, policydoc.AdminKey{Key: seedKey(60 + i), Label: "spare-" + strconv.Itoa(i+1), Kind: "recovery"})
				}
				d.AdminKeys = policydoc.NewList(keys...)
				return nil
			})},

			{id: "policy-accept-revoked-host-keys", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.RevokedHostKeys = policydoc.NewList(seedKey(40), seedKey(41))
				return nil
			})},
			{id: "policy-accept-grants-that-give-the-same-access", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Grants = policydoc.NewList(
					policydoc.Grant{Who: "agent-m", As: "logs", On: "tag:web"},
					policydoc.Grant{Who: "agent-m", As: "logs", On: "tag:web", TTL: policydoc.DefaultTTL},
					policydoc.Grant{Who: "agent-m", As: "logs", On: "s2", TTL: 1800},
					policydoc.Grant{Who: "agent-m", As: "logs", On: "s2", TTL: 1800},
					policydoc.Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/id", "/usr/bin/uptime")},
					policydoc.Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/uptime", "/usr/bin/id")},
				)
				return nil
			})},
			{id: "policy-accept-console-url", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Services.ConsoleURL = "https://console.example.test"
				return nil
			})},
			// A console_url at its cap of 224 bytes is accepted and 1 byte more is refused, so a reader that measures
			// anything but the URL's bytes, or is off by 1, fails one.
			{id: "policy-accept-console-url-at-cap", signer: "ed25519", ns: ns, build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Services.ConsoleURL = consoleURLOf(policydoc.MaxConsoleURL)
				return nil
			})},
			{id: "policy-refuse-console-url-over-cap", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Services.ConsoleURL = consoleURLOf(policydoc.MaxConsoleURL + 1)
				return nil
			})},
			// An expires 1 second past 9999-12-31T23:59:59Z, which policy.yaml's RFC 3339 spelling cannot write.
			{id: "policy-refuse-expires-over-cap", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				d.Expires = policydoc.MaxExpires + 1
				return nil
			})},
			{id: "policy-refuse-delegation-expires-over-cap", signer: "ed25519", ns: ns, reason: "Invalid", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				ops, _ := d.Delegations.Get("ops")
				ops.Expires = policydoc.MaxExpires + 1
				d.Delegations = put(d.Delegations, "ops", ops)
				return nil
			})},
			{id: "policy-refuse-revoked-host-key-fido", signer: "ed25519", ns: ns, reason: "Key", build: policy(func(_ *docMaterial, d *policydoc.Doc) error {
				s, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0x02)
				if err != nil {
					return err
				}
				d.RevokedHostKeys = policydoc.NewList(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))))
				return nil
			})},
			{id: "policy-refuse-revoked-host-key-in-2-roles", signer: "ed25519", ns: ns, reason: "Key", build: policy(func(m *docMaterial, d *policydoc.Doc) error {
				d.RevokedHostKeys = policydoc.NewList(m.key("ed25519"))
				return nil
			})},

			{id: "policy-accept-host-delegation", signer: "ed25519", ns: ns, build: hostDelegation(nil)},
			{id: "policy-refuse-host-delegation-not-lower-case", signer: "ed25519", ns: ns, reason: "Name", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) { web1.Host = "S1" })},
			{id: "policy-refuse-host-delegation-alias", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) { web1.Host = "s1-alias" })},
			{id: "policy-refuse-host-delegation-unknown-host", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) { web1.Host = "s9" })},
			{id: "policy-refuse-host-delegation-2-keys", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) {
				web1.Keys = policydoc.NewList(seedKey(14), seedKey(15))
			})},
			{id: "policy-refuse-host-delegation-kind-twice", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) {
				web1.Scope.Kinds = policydoc.NewList("cert", "cert")
			})},
			{id: "policy-refuse-host-delegation-policy-kind", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) {
				web1.Scope.Kinds = policydoc.NewList("cert", "policy")
			})},
			{id: "policy-refuse-host-delegation-host-twice", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(_ *policydoc.Doc, web1 *policydoc.Delegation) {
				web1.Scope.Hosts = policydoc.NewList("s1", "s1")
			})},
			{id: "policy-refuse-host-delegation-shared-host", signer: "ed25519", ns: ns, reason: "Invalid", build: hostDelegation(func(d *policydoc.Doc, _ *policydoc.Delegation) {
				d.Delegations = put(d.Delegations, "web2", webDelegation(seedKey(15)))
			})},
		}
	}}
}

func consoleURLOf(n int) string {
	const scheme = "https://"
	var b strings.Builder
	b.WriteString(scheme)
	left := n - len(scheme)
	for left > 63 {
		b.WriteString(strings.Repeat("c", 63) + ".")
		left -= 64
	}
	b.WriteString(strings.Repeat("d", left))
	return b.String()
}
