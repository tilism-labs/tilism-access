package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

const (
	signerTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	otherTenant  = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
	signerServer = "db1"
	// signerNow is the helper's clock, which every context holds. It is before the 94,608,000 seconds that a host
	// certificate may be valid for, so the certificate ends with signerExpires.
	signerNow       = 1_700_000_000
	signerExpires   = 1_750_000_000
	hostCertsExpiry = signerNow + 90
)

var hostCertsNonce = bytes.Repeat([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, 4)

const (
	answerPair  = "refusing to sign this publish as a pair"
	answerFirst = "refusing to sign the first publish"
	reasonShape = "Shape"
	reasonPlain = "PlainSSHSIG"
)

type signerRow struct {
	id       string
	argv     []string
	stdin    []byte
	baseline []byte
	bases    []byte
	want     string
	// reason is the Go sentinel that refuses the request before the helper runs, and answer the helper's answer to a
	// refusal.
	reason, answer, digest string
	held                   []string
	// carry is what pkg/bundle's CheckCarry judges of the request, for the row's test to hold to want. It is nil for a
	// row that CheckCarry does not judge, and it is no part of the case.
	carry *carryJudgement
}

func accepted(id string, argv []string, stdin, baseline []byte) signerRow {
	return signerRow{id: id, argv: argv, stdin: stdin, baseline: baseline, want: testvectors.Accept}
}

func refused(id string, argv []string, stdin, baseline []byte, reason, answer string) signerRow {
	return signerRow{id: id, argv: argv, stdin: stdin, baseline: baseline, want: testvectors.Refuse, reason: reason, answer: answer}
}

// signerKit keeps the first error and returns an empty document after it, so that a row reads as the document it makes and
// the error is read once.
type signerKit struct {
	err                  error
	admins               []string
	read                 string
	helper, host, report ssh.PublicKey
}

// newSignerKit reads the keys that the family uses. The read key and the report key are seeded P-384 keys, since keys/
// holds 1 P-384 key and that is an admin key here, and a key has 1 role.
func (g *gen) newSignerKit() (*signerKit, error) {
	lines := map[string]string{}
	for _, name := range []string{"ecdsa-p256", "ecdsa-p384", "ed25519"} {
		_, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		lines[name] = strings.TrimSpace(string(pub))
	}
	k := &signerKit{admins: []string{lines["ecdsa-p256"], lines["ecdsa-p384"]}, read: seedP384Key(1)}
	var err error
	if k.helper, _, _, _, err = ssh.ParseAuthorizedKey([]byte(lines["ecdsa-p256"])); err != nil {
		return nil, err
	}
	if k.host, _, _, _, err = ssh.ParseAuthorizedKey([]byte(lines["ed25519"])); err != nil {
		return nil, err
	}
	if k.report, _, _, _, err = ssh.ParseAuthorizedKey([]byte(seedP384Key(2))); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *signerKit) keep(err error) {
	if k.err == nil {
		k.err = err
	}
}

func document(ns string, msg []byte) signer.Document {
	return signer.Document{Data: sshsig.Preimage(ns, msg), Msg: msg}
}

func (k *signerKit) policyDoc(version uint64, previous string) policydoc.Doc {
	return policydoc.Doc{
		Tenant: signerTenant, Version: version, Previous: previous, Expires: signerExpires,
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: k.admins[0], Label: "laptop", Kind: "software"},
			policydoc.AdminKey{Key: k.admins[1], Label: "tablet", Kind: "software"},
		),
		AdminThreshold: 1,
		ReadKeys:       policydoc.NewList(policydoc.ReadKey{Key: k.read, Device: "tablet"}),
		Hosts:          ents(canon.Entry[policydoc.Host]{Name: signerServer}),
	}
}

// hostRoleRemoval builds a sign whose change only removes a server's own deploy role and yet widens power. A host's role
// replaces the global one whole, so dropping it gives deploy the global root shell on the server again.
func (k *signerKit) hostRoleRemoval() (baseline, stdin []byte) {
	global := ents(canon.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy", Sudo: policydoc.NewList("/bin/sh")}})
	held := k.policyDoc(1, "")
	held.Roles = global
	held.Hosts = ents(canon.Entry[policydoc.Host]{Name: signerServer, Value: policydoc.Host{
		Roles: ents(canon.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}}),
	}})
	first, _ := k.pair(held)
	dropped := k.policyDoc(2, policydoc.Hash(first.Msg))
	dropped.Roles = global
	next, _ := k.pair(dropped)
	return first.Msg, signer.MessageStdin(next.Data, next.Msg)
}

func (k *signerKit) pair(d policydoc.Doc) (policy, keyList signer.Document) {
	raw, err := policydoc.Encode(&d)
	k.keep(err)
	return document(policydoc.Namespace, raw), k.keyList(d, raw)
}

func (k *signerKit) keyList(d policydoc.Doc, raw []byte) signer.Document {
	kl, err := policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(raw)))
	k.keep(err)
	return document(policydoc.KeyListNamespace, kl)
}

// firstAndNextPolicy is the 1 place that builds version 2, so that the rows and the families that reuse their bundles
// hold the same one.
func (k *signerKit) firstAndNextPolicy() (policy1, keyList1 signer.Document, next policydoc.Doc) {
	policy1, keyList1 = k.pair(k.policyDoc(1, ""))
	return policy1, keyList1, k.policyDoc(2, policydoc.Hash(policy1.Msg))
}

func (k *signerKit) grants(d policydoc.Doc) bundle.Grants {
	return bundle.Grants{
		Tenant: d.Tenant, Server: signerServer, Version: 1, Expires: d.Expires,
		AdminKeys: bundle.NewList(k.admins...), AdminThreshold: d.AdminThreshold, ReadKeys: bundle.NewList(k.read),
	}
}

func (k *signerKit) bundle(g bundle.Grants) signer.Document {
	_, raw, err := bundle.NewGrantsDraft(g)
	k.keep(err)
	return document(bundle.NamespaceGrants, raw)
}

func (k *signerKit) hostKey(tenant string) signer.Document {
	raw, err := hostcert.NewKeyDoc(tenant, signerServer, k.report, time.Unix(signerNow, 0))
	k.keep(err)
	return document(hostreport.NamespaceHostKey, raw)
}

// tbsCapture signs nothing and keeps the bytes it was asked to sign, so that [ssh.Certificate.SignCert] hands over a
// certificate's bytes without a private key.
type tbsCapture struct {
	pub ssh.PublicKey
	tbs []byte
}

func (c *tbsCapture) PublicKey() ssh.PublicKey { return c.pub }

func (c *tbsCapture) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	c.tbs = data
	return &ssh.Signature{Format: c.pub.Type()}, nil
}

// hostCert has a fixed nonce, so that the certificate is the same on every run when ca signs without randomness.
func (k *signerKit) hostCert(ca ssh.Signer) *ssh.Certificate {
	cert := &ssh.Certificate{
		Key: k.host, CertType: ssh.HostCert, KeyId: signerServer, ValidPrincipals: []string{signerServer},
		ValidAfter: signerNow - 60, ValidBefore: signerExpires,
	}
	k.keep(cert.SignCert(bytes.NewReader(bytes.Repeat([]byte{9}, 32)), ca))
	return cert
}

func (k *signerKit) hostCertTBS() []byte {
	c := &tbsCapture{pub: k.helper}
	k.hostCert(c)
	return c.tbs
}

func (k *signerKit) certifiedGrants(g bundle.Grants) bundle.Grants {
	seed := sha256.Sum256([]byte("tlmaccess testvectors signer host certificate authority"))
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	k.keep(err)
	if err != nil {
		return g
	}
	g.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.hostCert(ca))))
	return g
}

// variant is p changed by edit, with its own slices so that the change reaches no other row.
func variant(p signer.Publish, edit func(*signer.Publish)) signer.Publish {
	p.Bundles, p.HostKeys = slices.Clone(p.Bundles), slices.Clone(p.HostKeys)
	edit(&p)
	return p
}

func (g *gen) signerRows() ([]signerRow, error) {
	k, err := g.newSignerKit()
	if err != nil {
		return nil, err
	}
	policy1, keyList1, next := k.firstAndNextPolicy()
	baseline := policy1.Msg
	policy2, keyList2 := k.pair(next)
	later := signer.Publish{Policy: policy2, KeyList: keyList2, Bundles: []signer.Document{k.bundle(k.grants(next))}, HostKeys: []signer.Document{k.hostKey(signerTenant)}}
	first := signer.Publish{Policy: policy1, KeyList: keyList1}
	tbs := [][]byte{k.hostCertTBS()}
	reissue := variant(later, func(p *signer.Publish) { p.HostKeys = nil })
	certsStdin := func(p signer.Publish) []byte { return p.HostCertsStdin(hostCertsNonce, hostCertsExpiry, tbs) }
	publishRefusal := func(id string, p signer.Publish, reason string) signerRow {
		return refused(id, []string{"sign-publish"}, p.Stdin(), baseline, reason, answerPair)
	}

	acceptCerts := accepted("sign-host-certs-accept-one-cert", []string{"sign-host-certs"}, certsStdin(reissue), baseline)
	acceptCerts.digest = signer.HostCertDigest(tbs)
	roleBaseline, roleStdin := k.hostRoleRemoval()

	otherNamespace := variant(later, func(p *signer.Publish) { p.Policy.Data = sshsig.Preimage(policydoc.KeyListNamespace, p.Policy.Msg) })
	notAPolicy := variant(later, func(p *signer.Publish) { p.Policy = document(policydoc.Namespace, []byte(`{"tenant":"x"}`)) })
	policyOne := variant(later, func(p *signer.Publish) { p.Policy, p.KeyList = policy1, keyList1 })
	droppedRead := next
	droppedRead.ReadKeys = policydoc.List[policydoc.ReadKey]{}
	untied := k.grants(next)
	untied.AdminThreshold = 2
	gap := k.policyDoc(3, policydoc.Hash(baseline))
	gapPolicy, gapKeyList := k.pair(gap)
	// helperRecovery is version 1 with the helper's admin key "laptop" of kind recovery, which only the helper refuses.
	helperRecovery := k.policyDoc(1, "")
	helperRecovery.AdminKeys = policydoc.NewList(
		policydoc.AdminKey{Key: k.admins[0], Label: "laptop", Kind: policydoc.KindRecovery},
		policydoc.AdminKey{Key: k.admins[1], Label: "tablet", Kind: "software"},
	)
	helperRecoveryPolicy, helperRecoveryKeyList := k.pair(helperRecovery)

	rows := []signerRow{
		accepted("sign-accept-host-cert", []string{"sign"}, tbs[0], nil),
		accepted("sign-message-accept-policy-next", []string{"sign", "--message-stdin"}, signer.MessageStdin(policy2.Data, policy2.Msg), baseline),
		accepted("sign-message-accept-host-role-removal-widens", []string{"sign", "--message-stdin"}, roleStdin, roleBaseline),
		accepted("sign-first-publish-accept-pair", []string{"sign-first-publish"}, first.Stdin(), nil),
		accepted("sign-publish-accept-bundle-host-key", []string{"sign-publish"}, later.Stdin(), baseline),
		acceptCerts,
		accepted("forget-first-publish-accept-version-1", []string{"forget-first-publish", policydoc.Hash(baseline)}, nil, baseline),

		publishRefusal("sign-publish-refuse-policy-namespace", otherNamespace, reasonShape),
		publishRefusal("sign-publish-refuse-policy-not-a-policy", notAPolicy, reasonShape),
		publishRefusal("sign-publish-refuse-version-1", policyOne, reasonShape),
		refused("sign-first-publish-refuse-version-2", []string{"sign-first-publish"}, signer.Publish{Policy: policy2, KeyList: keyList2}.Stdin(), nil, reasonShape, answerFirst),
		refused("sign-first-publish-refuse-helper-key-recovery", []string{"sign-first-publish"},
			signer.Publish{Policy: helperRecoveryPolicy, KeyList: helperRecoveryKeyList}.Stdin(), nil, "", answerFirst),
		publishRefusal("sign-publish-refuse-key-list-not-the-policys", variant(later, func(p *signer.Publish) { p.KeyList = k.keyList(droppedRead, p.Policy.Msg) }), reasonShape),
		publishRefusal("sign-publish-refuse-bundle-not-tied", variant(later, func(p *signer.Publish) { p.Bundles[0] = k.bundle(untied) }), reasonShape),
		publishRefusal("sign-publish-refuse-bundle-server-twice", variant(later, func(p *signer.Publish) { p.Bundles = append(p.Bundles, p.Bundles[0]) }), reasonShape),
		publishRefusal("sign-publish-refuse-host-key-other-tenant", variant(later, func(p *signer.Publish) { p.HostKeys[0] = k.hostKey(otherTenant) }), reasonShape),
		publishRefusal("sign-publish-refuse-host-keys-over-servers", variant(later, func(p *signer.Publish) { p.HostKeys = append(p.HostKeys, p.HostKeys[0]) }), reasonShape),
		publishRefusal("sign-publish-refuse-login-cert-sshsig", variant(later, func(p *signer.Publish) { p.LoginCert = sshsig.Preimage(policydoc.Namespace, []byte("a message")) }), reasonPlain),
		refused("sign-host-certs-refuse-bundle-has-host-cert", []string{"sign-host-certs"},
			certsStdin(variant(reissue, func(p *signer.Publish) { p.Bundles[0] = k.bundle(k.certifiedGrants(k.grants(next))) })), baseline, reasonShape, testvectors.AnswerOther),
		refused("sign-refuse-sshsig-preimage", []string{"sign"}, sshsig.Preimage(policydoc.Namespace, []byte("a message")), nil, reasonPlain, testvectors.AnswerOther),
		publishRefusal("sign-publish-refuse-version-gap", variant(later, func(p *signer.Publish) { p.Policy, p.KeyList = gapPolicy, gapKeyList }), ""),
	}
	rows = append(rows, k.heldRows(first, k.policyDoc(1, ""))...)
	carry := newCarryKit(k)
	rows = append(rows, carry.carryRows()...)
	rows = append(rows, carry.recoveryRows()...)
	rows = append(rows, carry.recordRows()...)
	return rows, k.err
}
