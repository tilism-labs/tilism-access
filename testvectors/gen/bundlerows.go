package main

import (
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func ents[V any](pairs ...canon.Entry[V]) canon.Entries[V] {
	e, err := canon.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func put[V any](e canon.Entries[V], name string, v V) canon.Entries[V] {
	var pairs []canon.Entry[V]
	for i := range e.Len() {
		if p := e.At(i); p.Name != name {
			pairs = append(pairs, p)
		}
	}
	return ents(append(pairs, canon.Entry[V]{Name: name, Value: v})...)
}

// mutate returns a build that changes the canonical bytes that base makes, as text. It fails when the change changes
// nothing, so that a row cannot pass by testing the base.
func mutate(base func(*docMaterial) ([]byte, error), change func(string) string) func(*docMaterial) ([]byte, error) {
	return func(m *docMaterial) ([]byte, error) {
		raw, err := base(m)
		if err != nil {
			return nil, err
		}
		out := change(string(raw))
		if out == string(raw) {
			return nil, errors.New("the change did not change the document")
		}
		return []byte(out), nil
	}
}

// These text changes assume that the last key of the document is "version", as canonical order puts it for both
// documents.
func withSpace(s string) string { return strings.Replace(s, "{", "{ ", 1) }
func withExtra(s string) string { return strings.TrimSuffix(s, "}") + `,"zextra":1}` }
func withoutTenant(tenant string) func(string) string {
	return func(s string) string { return strings.Replace(s, `,"tenant":"`+tenant+`"`, "", 1) }
}

func adminKeyLine(respell func(string) string) func(*docMaterial) ([]byte, error) {
	return grants(func(m *docMaterial, g *bundle.Grants) error {
		g.AdminKeys = bundle.NewList(respell(m.key("ed25519")), m.key("ecdsa-p256"))
		return nil
	})
}

// withTrailingBits respells the key line so that the last base64 character of the key carries a bit that the blob does
// not have, so the line is the same key spelled another way. It fails when the key has no unused bits.
func withTrailingBits(line string) (string, error) {
	typ, rest, _ := strings.Cut(line, " ")
	b64, comment, _ := strings.Cut(rest, " ")
	body := strings.TrimRight(b64, "=")
	if len(body) == len(b64) {
		return "", errors.New("the key's base64 has no padding, so it has no unused bits")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, body[len(body)-1])
	if last < 0 {
		return "", errors.New("the last character of the key's base64 is not in the alphabet")
	}
	return typ + " " + body[:len(body)-1] + string(alphabet[last^1]) + b64[len(body):] + " " + comment, nil
}

type rsaWire struct {
	Name string
	E, N []byte
}

func respellRSA(line string, edit func(*rsaWire)) (string, error) {
	typ, rest, _ := strings.Cut(line, " ")
	b64, comment, _ := strings.Cut(rest, " ")
	wire, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	var w rsaWire
	if err := ssh.Unmarshal(wire, &w); err != nil {
		return "", err
	}
	edit(&w)
	return typ + " " + base64.StdEncoding.EncodeToString(ssh.Marshal(w)) + " " + comment, nil
}

// withRedundantZero respells an RSA key line with 1 more leading zero byte in the modulus. The parser reads the key and
// writes it back without the byte.
func withRedundantZero(line string) (string, error) {
	return respellRSA(line, func(w *rsaWire) { w.N = append([]byte{0}, w.N...) })
}

// withNegatedModulus respells an RSA key line with the modulus -M in place of M. The parser reads an integer with its top
// bit set as negative and Go verifies with the magnitude, so the line is a second key of the secret of M.
func withNegatedModulus(line string) (string, error) {
	return respellRSA(line, func(w *rsaWire) {
		n := new(big.Int).SetBytes(w.N)
		w.N = ssh.Marshal(struct{ N *big.Int }{n.Neg(n)})[4:]
	})
}

// fidoLineWithApplication writes the FIDO twin of the ed25519 key of seed n with the application app. x/crypto reads the
// application as any bytes and writes it back as it read it, so the line is 1 spelling of a key that sshd reads otherwise.
func fidoLineWithApplication(n int, app string) (string, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(seedKey(n)))
	if err != nil {
		return "", err
	}
	var w struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(k.Marshal(), &w); err != nil {
		return "", err
	}
	wire := ssh.Marshal(struct {
		Name string
		Key  []byte
		App  string
	}{ssh.KeyAlgoSKED25519, w.Key, app})
	return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(wire) + " k" + fmt.Sprint(n), nil
}

// ecdsaLineWithSmallX writes the P-256 key whose point has the smallest x on the curve. x/crypto takes any point on the
// curve, and sshd refuses one whose x has no more than half the bits of the curve's order.
func ecdsaLineWithSmallX() (string, error) {
	c := elliptic.P256().Params()
	for x := int64(1); x < 64; x++ {
		bx := big.NewInt(x)
		rhs := new(big.Int).Exp(bx, big.NewInt(3), c.P)
		rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), bx))
		rhs.Add(rhs, c.B)
		rhs.Mod(rhs, c.P)
		y := new(big.Int).ModSqrt(rhs, c.P)
		if y == nil {
			continue
		}
		point := make([]byte, 65)
		point[0] = 4
		bx.FillBytes(point[1:33])
		y.FillBytes(point[33:])
		wire := ssh.Marshal(struct {
			Name, Curve string
			Point       []byte
		}{ssh.KeyAlgoECDSA256, "nistp256", point})
		return ssh.KeyAlgoECDSA256 + " " + base64.StdEncoding.EncodeToString(wire) + " small-x", nil
	}
	return "", errors.New("no P-256 point has an x below 64")
}

func twiceTenant(tenant string) func(string) string {
	return func(s string) string {
		one := `"tenant":"` + tenant + `"`
		return strings.Replace(s, one, one+","+one, 1)
	}
}
func versionAsText(s string) string {
	i := strings.LastIndex(s, `"version":`)
	return s[:i] + `"version":"` + strings.TrimSuffix(s[i+len(`"version":`):], "}") + `"}`
}

func baseGrants(m *docMaterial) bundle.Grants {
	return bundle.Grants{
		Tenant: tenantID, Server: "s2", Version: 2, Previous: "sha256:" + strings.Repeat("0", 64), Expires: 2_000_000_000,
		AdminKeys: bundle.NewList(m.key("ed25519"), m.key("ecdsa-p256")), AdminThreshold: 2,
		ReadKeys:     bundle.NewList(seedP384Key(1)),
		Agents:       ents(canon.Entry[bundle.Agent]{Name: "agent-m", Value: bundle.Agent{Keys: bundle.NewList(m.key("rsa-2048"))}}),
		RoutineCA:    seedKey(5),
		NarrowingKey: m.key("ecdsa-p521"),
		SyncKeys:     bundle.NewList(seedP384Key(7)), RoutineSyncHours: 24,
		Delegations: ents(canon.Entry[bundle.Delegation]{Name: "ci", Value: bundle.Delegation{
			Keys: bundle.NewList(m.key("ecdsa-p384"), seedKey(9)), Quorum: 2, Expires: 4_000_000_000,
			Scope: bundle.DelegationScope{
				Hosts: bundle.NewList("s2"), Kinds: bundle.NewList("cert", "policy"), Accounts: bundle.NewList("deploy"),
			},
		}}),
		Accounts: ents(
			canon.Entry[bundle.Account]{Name: "deploy", Value: bundle.Account{
				RoutinePrincipals: bundle.NewList("deploy@s2"),
				Bounded:           bundle.NewList(bundle.Line{CA: "ci", Principal: "deploy@s2", Command: "/usr/local/bin/deploy", From: "192.0.2.0/24"}),
				Delegated:         ents(canon.Entry[bundle.List[string]]{Name: "ci", Value: bundle.NewList("ci-job@s2")}),
			}},
			canon.Entry[bundle.Account]{Name: "logs", Value: bundle.Account{RoutinePrincipals: bundle.NewList("logs@s2")}},
			canon.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("ops@s2")}},
			canon.Entry[bundle.Account]{Name: "root", Value: bundle.Account{AdminPrincipals: bundle.NewList("root@s2")}},
		),
		Roles: ents(
			canon.Entry[bundle.AccessRole]{Name: "deploy", Value: bundle.AccessRole{Account: "deploy", SudoAs: ents(canon.Entry[bundle.List[string]]{Name: "www", Value: bundle.NewList("/usr/bin/nginx -s reload")})}},
			canon.Entry[bundle.AccessRole]{Name: "logs", Value: bundle.AccessRole{Account: "logs", Groups: bundle.NewList("systemd-journal")}},
			canon.Entry[bundle.AccessRole]{Name: "ops", Value: bundle.AccessRole{Account: "ops", Sudo: bundle.NewList("/usr/bin/systemctl restart caddy")}},
		),
		BreakGlass: bundle.NewList(seedKey(10)),
	}
}

func grants(edit func(*docMaterial, *bundle.Grants) error) func(*docMaterial) ([]byte, error) {
	return func(m *docMaterial) ([]byte, error) {
		g := baseGrants(m)
		if edit != nil {
			if err := edit(m, &g); err != nil {
				return nil, err
			}
		}
		return encode(&g)
	}
}

func confirmBy(_ *docMaterial, g *bundle.Grants) error {
	g.ConfirmBy = 1_900_000_000
	return nil
}

var aRecordID = "sha256:" + strings.Repeat("ab", 32)

func baseRevocation(m *docMaterial, role string) bundle.Revocation {
	r := bundle.Revocation{Tenant: tenantID, Scope: "server:s2", TS: 1_700_000_000}
	switch role {
	case "narrowing":
		r.Role, r.Add = role, bundle.NewList(bundle.Target{CA: seedKey(5), Serial: 1201, NotAfter: 2_000_000_000})
	case "agent":
		r.Role, r.Add = role, bundle.NewList(bundle.Target{Key: m.key("rsa-2048")})
	case "delegated:ci":
		r.Role, r.Add = role, bundle.NewList(bundle.Target{CA: seedKey(8), ID: "agent-m"})
	default:
		r.Role, r.Add = "owner", bundle.NewList(bundle.Target{Key: seedKey(20)})
	}
	return r
}

func revocation(role string, edit func(*docMaterial, *bundle.Revocation)) func(*docMaterial) ([]byte, error) {
	return func(m *docMaterial) ([]byte, error) {
		r := baseRevocation(m, role)
		if edit != nil {
			edit(m, &r)
		}
		return encode(&r)
	}
}

func syncProof(edit func(*bundle.SyncProof)) func(*docMaterial) ([]byte, error) {
	return func(*docMaterial) ([]byte, error) {
		p := bundle.SyncProof{
			Aud:      "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:" + strings.Repeat("ab", 32),
			HeadHash: "sha256:" + strings.Repeat("0", 64), HeadVersion: 2, Host: "s2", Nonce: strings.Repeat("0123456789abcdef", 4),
			Records: "sha256:af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc", TS: 1_700_000_000,
		}
		if edit != nil {
			edit(&p)
		}
		return encode(&p)
	}
}

func bundleParse(namespace string, raw []byte) error {
	kinds := map[string]bundle.Kind{
		bundle.NamespaceGrants: bundle.KindGrants, bundle.NamespaceGrantsDelegated: bundle.KindGrantsDelegated,
		bundle.NamespaceRevokeOwner: bundle.KindRevokeOwner, bundle.NamespaceRevokeNarrowing: bundle.KindRevokeNarrowing,
		bundle.NamespaceRevokeAgent: bundle.KindRevokeAgent, bundle.NamespaceRevokeDelegated: bundle.KindRevokeDelegated,
		bundle.NamespaceSync: bundle.KindSync,
	}
	kind, ok := kinds[namespace]
	if !ok {
		return fmt.Errorf("no object type for the namespace %q", namespace)
	}
	_, err := bundle.ParseDraft(kind, raw)
	return err
}

func bundleFamily() docFamily {
	return docFamily{name: "bundle", parse: bundleParse, rows: func() []docRow {
		const g, gd = bundle.NamespaceGrants, bundle.NamespaceGrantsDelegated
		const ro, rn, ra, rd = bundle.NamespaceRevokeOwner, bundle.NamespaceRevokeNarrowing, bundle.NamespaceRevokeAgent, bundle.NamespaceRevokeDelegated
		const sy = bundle.NamespaceSync
		base := grants(nil)
		hostCert := func(m *docMaterial, g *bundle.Grants) (err error) {
			g.HostCert, err = m.cert(true)
			return err
		}
		return []docRow{
			{id: "grants-accept-base", signer: "ed25519", ns: g, build: base},
			{id: "grants-accept-host-cert", signer: "ed25519", ns: g, build: grants(hostCert)},
			{id: "grants-accept-host-cert-keep", signer: "ed25519", ns: g, build: grants(func(_ *docMaterial, g *bundle.Grants) error { g.HostCertKeep = true; return nil })},
			{id: "grants-accept-customer-run-routine-ca", signer: "ed25519", ns: g, build: grants(func(_ *docMaterial, g *bundle.Grants) error {
				g.RoutineCAOperator = names.OperatorCustomer
				g.Accounts = put(g.Accounts, "ops", bundle.Account{RoutinePrincipals: bundle.NewList("ops@s2")})
				return nil
			})},
			{id: "grants-accept-recovery-keys", signer: "ed25519", ns: g, build: grants(func(m *docMaterial, g *bundle.Grants) error {
				g.RecoveryKeys = bundle.NewList(m.key("ecdsa-p256"))
				return nil
			})},
			{id: "grants-accept-root-and-break-glass-account", signer: "ed25519", ns: g, build: grants(func(_ *docMaterial, g *bundle.Grants) error {
				g.RootAccount, g.BreakGlassAccount = "tlmroot", "owner"
				return nil
			})},
			{id: "grants-delegated-accept-base", signer: "ecdsa-p384", ns: gd, build: base},
			{id: "grants-accept-confirm-by", signer: "ed25519", ns: g, build: grants(confirmBy)},
			{id: "grants-delegated-refuse-confirm-by", signer: "ecdsa-p384", ns: gd, reason: "Invalid", build: grants(confirmBy)},

			{id: "revoke-owner-accept-every-entry-shape", signer: "ed25519", ns: ro, build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) {
				r.Add = bundle.NewList(
					bundle.Target{Key: seedKey(20)},
					bundle.Target{CA: seedKey(5), Serial: 1201},
					bundle.Target{CA: seedKey(5), ID: "agent-m", NotAfter: 2_000_000_000},
					bundle.Target{CA: seedKey(5), Principal: "deploy@s2"},
					bundle.Target{CA: seedKey(5), Principal: "deploy@s2", Command: "/usr/local/bin/deploy"},
				)
				r.Retire = bundle.NewList(aRecordID)
			})},
			{id: "revoke-owner-accept-tenant-scope", signer: "ed25519", ns: ro, build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) { r.Scope = "tenant" })},
			{id: "revoke-narrowing-accept", signer: "ecdsa-p521", ns: rn, build: revocation("narrowing", nil)},
			{id: "revoke-agent-accept", signer: "ed25519-other", ns: ra, build: revocation("agent", nil)},
			{id: "revoke-delegated-accept", signer: "ecdsa-p384", ns: rd, build: revocation("delegated:ci", nil)},

			{id: "grants-refuse-not-canonical", signer: "ed25519", ns: g, reason: "NotCanonical", build: mutate(base, withSpace)},
			{id: "grants-refuse-duplicate-key", signer: "ed25519", ns: g, reason: "DuplicateKey", build: mutate(base, twiceTenant(tenantID))},
			{id: "grants-refuse-unknown-field", signer: "ed25519", ns: g, reason: "UnknownField", build: mutate(base, withExtra)},
			{id: "grants-refuse-missing-field", signer: "ed25519", ns: g, reason: "MissingField", build: mutate(base, withoutTenant(tenantID))},
			{id: "grants-refuse-wrong-type", signer: "ed25519", ns: g, reason: "FieldType", build: mutate(base, versionAsText)},
			{id: "grants-refuse-over-a-cap", signer: "ed25519", ns: g, reason: "Limit", build: grants(func(_ *docMaterial, g *bundle.Grants) error {
				g.SyncKeys = bundle.NewList(seedP384Key(31), seedP384Key(32), seedP384Key(33), seedP384Key(34), seedP384Key(35))
				return nil
			})},

			{id: "grants-refuse-unknown-namespace", signer: "ed25519", ns: "tlmaccess-other", reason: "UnknownNamespace", build: base},

			{id: "sync-accept", signer: "ecdsa-p384", ns: sy, build: syncProof(nil)},
			{id: "sync-refuse-aud-over-cap", signer: "ecdsa-p384", ns: sy, reason: "Limit", build: syncProof(func(p *bundle.SyncProof) { p.Aud = strings.Repeat("a", 225) })},
			{id: "sync-refuse-not-canonical", signer: "ecdsa-p384", ns: sy, reason: "NotCanonical", build: mutate(syncProof(nil), withSpace)},
			{id: "sync-refuse-wrong-type", signer: "ecdsa-p384", ns: sy, reason: "FieldType", build: mutate(syncProof(nil), func(s string) string {
				return strings.Replace(s, `"head_version":2`, `"head_version":"2"`, 1)
			})},
			{id: "sync-refuse-empty-aud", signer: "ecdsa-p384", ns: sy, reason: "Invalid", build: syncProof(func(p *bundle.SyncProof) { p.Aud = "" })},
			{id: "sync-refuse-missing-field", signer: "ecdsa-p384", ns: sy, reason: "MissingField", build: mutate(syncProof(nil), func(s string) string {
				return strings.Replace(s, `,"ts":1700000000`, ``, 1)
			})},
			{id: "sync-refuse-head-hash-without-prefix", signer: "ecdsa-p384", ns: sy, reason: "Invalid", build: syncProof(func(p *bundle.SyncProof) { p.HeadHash = strings.Repeat("0", 64) })},
			{id: "sync-refuse-head-version-0", signer: "ecdsa-p384", ns: sy, reason: "Invalid", build: syncProof(func(p *bundle.SyncProof) { p.HeadVersion = 0 })},
			{id: "sync-refuse-host-that-is-no-host-name", signer: "ecdsa-p384", ns: sy, reason: "Name", build: syncProof(func(p *bundle.SyncProof) { p.Host = "s_2" })},
			{id: "sync-refuse-nonce-of-63-digits", signer: "ecdsa-p384", ns: sy, reason: "Invalid", build: syncProof(func(p *bundle.SyncProof) { p.Nonce = p.Nonce[1:] })},
			{id: "sync-refuse-records-in-upper-case", signer: "ecdsa-p384", ns: sy, reason: "Invalid", build: syncProof(func(p *bundle.SyncProof) { p.Records = "sha256:" + strings.Repeat("AB", 32) })},
			{id: "sync-refuse-ns-field", signer: "ecdsa-p384", ns: sy, reason: "UnknownField", build: mutate(syncProof(nil), func(s string) string {
				return strings.Replace(s, `,"records":`, `,"ns":"`+sy+`","records":`, 1)
			})},

			{id: "grants-refuse-bad-tenant", signer: "ed25519", ns: g, reason: "Name", build: grants(func(_ *docMaterial, g *bundle.Grants) error { g.Tenant = "a1.example.test"; return nil })},
			{id: "grants-refuse-admin-key-twice", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				g.AdminKeys = bundle.NewList(m.key("ed25519"), m.key("ed25519"))
				return nil
			})},
			{id: "grants-refuse-host-cert-that-is-a-user-cert", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) (err error) {
				g.HostCert, err = m.cert(false)
				return err
			})},
			{id: "grants-refuse-recovery-key-not-admin", signer: "ed25519", ns: g, reason: "Invalid", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				g.RecoveryKeys = bundle.NewList(m.key("rsa-2048"))
				return nil
			})},
			{id: "grants-refuse-version-0", signer: "ed25519", ns: g, reason: "Invalid", build: grants(func(_ *docMaterial, g *bundle.Grants) error { g.Version = 0; return nil })},
			{id: "grants-refuse-host-cert-and-keep", signer: "ed25519", ns: g, reason: "Invalid", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				g.HostCertKeep = true
				return hostCert(m, g)
			})},

			{id: "grants-refuse-key-line-with-2-spaces", signer: "ed25519", ns: g, reason: "Key", build: adminKeyLine(func(l string) string { return strings.Replace(l, " ", "  ", 1) })},
			{id: "grants-refuse-key-line-with-a-leading-space", signer: "ed25519", ns: g, reason: "Key", build: adminKeyLine(func(l string) string { return " " + l })},
			{id: "grants-refuse-key-line-with-a-trailing-space", signer: "ed25519", ns: g, reason: "Key", build: adminKeyLine(func(l string) string { return l + " " })},
			{id: "grants-refuse-key-line-with-trailing-bits-in-the-base64", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				line, err := withTrailingBits(m.key("ecdsa-p256"))
				g.AdminKeys = bundle.NewList(m.key("ed25519"), line)
				return err
			})},

			{id: "grants-refuse-key-line-with-a-non-minimal-rsa-integer", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				line, err := withRedundantZero(m.key("rsa-2048"))
				g.Agents = ents(canon.Entry[bundle.Agent]{Name: "agent-m", Value: bundle.Agent{Keys: bundle.NewList(line)}})
				return err
			})},
			{id: "grants-refuse-key-line-with-a-negative-rsa-modulus", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				line, err := withNegatedModulus(m.key("rsa-2048"))
				g.Agents = ents(canon.Entry[bundle.Agent]{Name: "agent-m", Value: bundle.Agent{Keys: bundle.NewList(line)}})
				return err
			})},
			// x/crypto reads a FIDO application as any bytes and an ECDSA point on its curve whatever its size, and sshd refuses both.
			{id: "grants-refuse-key-line-with-a-nul-at-the-end-of-a-fido-application", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				line, err := fidoLineWithApplication(21, "ssh:\x00")
				g.AdminKeys = bundle.NewList(m.key("ed25519"), line)
				return err
			})},
			{id: "grants-refuse-key-line-with-a-small-ecdsa-coordinate", signer: "ed25519", ns: g, reason: "Key", build: grants(func(m *docMaterial, g *bundle.Grants) error {
				line, err := ecdsaLineWithSmallX()
				g.AdminKeys = bundle.NewList(m.key("ed25519"), line)
				return err
			})},

			{id: "revoke-owner-refuse-no-entries", signer: "ed25519", ns: ro, reason: "Invalid", build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) { r.Add = bundle.List[bundle.Target]{} })},
			{id: "revoke-owner-refuse-role-of-another-namespace", signer: "ed25519", ns: ro, reason: "Invalid", build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) { r.Role = "narrowing" })},
			{id: "revoke-narrowing-refuse-retire", signer: "ecdsa-p521", ns: rn, reason: "Invalid", build: revocation("narrowing", func(_ *docMaterial, r *bundle.Revocation) { r.Retire = bundle.NewList(aRecordID) })},
			{id: "revoke-owner-refuse-clear", signer: "ed25519", ns: ro, reason: "UnknownField", build: mutate(revocation("owner", nil), func(s string) string {
				return strings.Replace(s, `],"role"`, `],"clear":[{"index":0,"record":"`+aRecordID+`"}],"role"`, 1)
			})},
			{id: "revoke-owner-refuse-of", signer: "ed25519", ns: ro, reason: "UnknownField", build: mutate(revocation("owner", nil), func(s string) string {
				return strings.Replace(s, `"}],"role"`, `","of":{"index":0,"record":"`+aRecordID+`"}}],"role"`, 1)
			})},
			{id: "revoke-owner-refuse-bad-scope", signer: "ed25519", ns: ro, reason: "Name", build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) { r.Scope = "everything" })},
			{id: "revoke-owner-refuse-entry-that-is-a-key-and-a-ca", signer: "ed25519", ns: ro, reason: "Invalid", build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) {
				r.Add = bundle.NewList(bundle.Target{Key: seedKey(20), CA: seedKey(5)})
			})},
			{id: "revoke-owner-refuse-key-that-is-not-a-key", signer: "ed25519", ns: ro, reason: "Key", build: revocation("owner", func(_ *docMaterial, r *bundle.Revocation) {
				r.Add = bundle.NewList(bundle.Target{Key: "junk"})
			})},
		}
	}}
}
