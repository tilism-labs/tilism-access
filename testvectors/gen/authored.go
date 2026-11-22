package main

import (
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/testvectors"
)

type row struct {
	id string
	// key is the fixed key whose public half the case trusts. It is empty for a case with a key of its own, because a
	// FIDO key that signs in software has no file.
	key     string
	msg, ns string
	reason  string
	build   func(m *material) (built, error)
}

type built struct{ sig, pub []byte }

type material struct {
	signers map[string]ssh.Signer
	good    []byte
	pubs    map[string][]byte
}

func (g *gen) material() (*material, error) {
	m := &material{signers: map[string]ssh.Signer{}, pubs: map[string][]byte{}}
	for _, name := range append([]string{"ed25519-other"}, fixedKeys...) {
		priv, pub, err := g.readKey(name)
		if err != nil {
			return nil, err
		}
		s, err := ssh.ParsePrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", name, err)
		}
		m.signers[name], m.pubs[name] = s, pub
	}
	good, err := sshsig.Sign(m.signers["ed25519"], signNamespace, []byte(messages[msgRefusal]))
	if err != nil {
		return nil, err
	}
	m.good = good
	return m, nil
}

func (m *material) build(r row) (*rec, error) {
	b, err := r.build(m)
	if err != nil {
		return nil, err
	}
	rc := &rec{id: r.id, namespace: cmpOr(r.ns, signNamespace), source: testvectors.SourceAuthored, openssh: map[string]string{},
		msg: []byte(messages[r.msg]), sig: b.sig,
		files: map[string]string{"msg": r.msg, "sig": "sig/" + r.id + ".sig"}}
	if r.key != "" {
		rc.pub = m.pubs[r.key]
		rc.files["pub"] = "../keys/" + r.key + ".pub"
	} else {
		rc.pub = b.pub
		rc.files["pub"] = "pub/" + r.id + ".pub"
	}
	return rc, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (m *material) forge(key string, f sshsigtest.Forgery) ([]byte, error) {
	s, ok := m.signers[key]
	if !ok {
		return nil, fmt.Errorf("no fixed key %q", key)
	}
	return sshsigtest.Forge(s, signNamespace, []byte(messages[msgRefusal]), f)
}

func ptr[T any](v T) *T { return &v }

// authoredRows are the rows of the sshsig family. Each has the id prefix refusal- when pkg/sshsig's refusal table reads
// it, and the FIDO cases that every version verifies have none.
func authoredRows() []row {
	good := func(m *material) (built, error) { return built{sig: m.good}, nil }
	forged := func(key string, f sshsigtest.Forgery) func(*material) (built, error) {
		return func(m *material) (built, error) {
			sig, err := m.forge(key, f)
			return built{sig: sig}, err
		}
	}
	var rows []row
	add := func(r row) {
		if r.msg == "" {
			r.msg = msgRefusal
		}
		rows = append(rows, r)
	}

	add(row{id: "refusal-control-unmodified", key: "ed25519", build: good})

	add(row{id: "refusal-namespace-other", key: "ed25519", ns: "tlmaccess-other", reason: "Namespace", build: good})
	add(row{id: "refusal-message-changed", key: "ed25519", msg: msgTampered, reason: "BadSignature", build: good})
	add(row{id: "refusal-untrusted-key-hash-sha384", key: "ed25519", reason: "UntrustedKey", build: forged("ed25519-other", sshsigtest.Forgery{HashAlg: ptr("sha384")})})
	for _, alg := range []string{"sha1", "sha384"} {
		add(row{id: "refusal-hash-" + alg, key: "ed25519", reason: "HashAlgorithm", build: forged("ed25519", sshsigtest.Forgery{HashAlg: ptr(alg)})})
	}

	armor := func(id string, change func(good string, lines, body []string) string) {
		add(row{id: "refusal-armor-" + id, key: "ed25519", reason: "Armor", build: func(m *material) (built, error) {
			text := string(m.good)
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			return built{sig: []byte(change(text, lines, lines[1:len(lines)-1]))}, nil
		}})
	}
	armor("no-header", func(_ string, lines, _ []string) string { return strings.Join(lines[1:], "\n") + "\n" })
	armor("header-altered", func(g string, _, _ []string) string {
		return strings.Replace(g, "BEGIN SSH SIGNATURE", "BEGIN SSH SIGNATURF", 1)
	})
	armor("no-footer", func(_ string, lines, _ []string) string { return strings.Join(lines[:len(lines)-1], "\n") + "\n" })
	armor("footer-cut-short", func(g string, _, _ []string) string { return g[:len(g)-6] })
	armor("footer-altered", func(g string, _, _ []string) string {
		return strings.Replace(g, "END SSH SIGNATURE", "END SSH SIGNATURF", 1)
	})
	armor("text-before-header", func(g string, _, _ []string) string { return "x\n" + g })
	armor("blank-line-before-header", func(g string, _, _ []string) string { return "\n" + g })
	armor("text-after-footer", func(g string, _, _ []string) string { return g + "x\n" })
	armor("blank-line-after-footer", func(g string, _, _ []string) string { return g + "\n" })
	armor("carriage-return-inside-line", func(g string, _, body []string) string {
		return strings.Replace(g, body[0][:10], body[0][:5]+"\r"+body[0][5:10], 1)
	})
	armor("crlf-line-ends", func(g string, _, _ []string) string { return strings.ReplaceAll(g, "\n", "\r\n") })
	armor("blank-line-inside-body", func(g string, _, body []string) string {
		return strings.Replace(g, "\n"+body[1], "\n\n"+body[1], 1)
	})
	armor("character-outside-base64", func(g string, _, body []string) string { return strings.Replace(g, body[0][:4], "AA!A", 1) })
	// maxArmored of pkg/sshsig is 16 KiB, so 32 KiB of blob is twice what it reads.
	armor("over-the-size-limit", func(string, []string, []string) string { return string(sshsigtest.Armor(make([]byte, 32<<10))) })
	armor("empty-input", func(string, []string, []string) string { return "" })
	armor("header-and-footer-only", func(string, []string, []string) string {
		return "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"
	})

	blob := func(id string, build func(m *material, goodBlob []byte) ([]byte, error)) {
		add(row{id: "refusal-blob-" + id, key: "ed25519", reason: "Format", build: func(m *material) (built, error) {
			raw, err := sshsigtest.Blob(m.good)
			if err != nil {
				return built{}, err
			}
			out, err := build(m, raw)
			return built{sig: out}, err
		}})
	}
	forgedBlob := func(id string, f sshsigtest.Forgery) {
		blob(id, func(m *material, _ []byte) ([]byte, error) { return m.forge("ed25519", f) })
	}
	cut := func(id string, n func(b []byte) int) {
		blob(id, func(_ *material, b []byte) ([]byte, error) { return sshsigtest.Armor(b[:n(b)]), nil })
	}
	blob("magic-is-not-sshsig", func(_ *material, b []byte) ([]byte, error) {
		b = append([]byte(nil), b...)
		b[0] = 'X'
		return sshsigtest.Armor(b), nil
	})
	forgedBlob("version-0", sshsigtest.Forgery{Version: ptr(uint32(0))})
	forgedBlob("version-2", sshsigtest.Forgery{Version: ptr(uint32(2))})
	forgedBlob("version-16777217", sshsigtest.Forgery{Version: ptr(uint32(1<<24 + 1))})
	forgedBlob("reserved-tag-signed", sshsigtest.Forgery{Reserved: "tag"})
	forgedBlob("reserved-tag-unsigned", sshsigtest.Forgery{BlobReserved: ptr("tag")})
	forgedBlob("byte-after-signature", sshsigtest.Forgery{AfterSig: []byte{0}})
	forgedBlob("second-signature-after-the-first", sshsigtest.Forgery{AfterSig: ssh.Marshal(struct{ A, B string }{"x", "y"})})
	cut("cut-after-version", func([]byte) int { return 10 })
	cut("cut-inside-public-key", func([]byte) int { return 30 })
	cut("cut-inside-signature", func(b []byte) int { return len(b) - 10 })
	blob("length-runs-past-the-end", func(_ *material, b []byte) ([]byte, error) {
		return sshsigtest.Armor(append(append([]byte(nil), b[:10]...), 0xff, 0xff, 0xff, 0xff, 1, 2, 3)), nil
	})

	sigRow := func(id, key, reason string, f sshsigtest.Forgery) {
		add(row{id: "refusal-" + id, key: key, reason: reason, build: forged(key, f)})
	}
	sigRow("ed25519-byte-after-signature", "ed25519", "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Rest = []byte{0} }})
	sigRow("ed25519-key-ecdsa-signature-format", "ed25519", "SignatureAlgorithm", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Format = ssh.KeyAlgoECDSA256 }})
	sigRow("ed25519-s-plus-group-order", "ed25519", "BadSignature", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) {
		const order = "7237005577332262213973186563042994240857116359379907606001950938285454250989"
		l, _ := new(big.Int).SetString(order, 10)
		sv := new(big.Int).SetBytes(reverse(sg.Blob[32:]))
		copy(sg.Blob[32:], reverse(sv.Add(sv, l).FillBytes(make([]byte, 32))))
	}})
	sigRow("ecdsa-byte-after-s", "ecdsa-p256", "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Blob = append(sg.Blob, 0) }})
	sigRow("ecdsa-redundant-leading-zeros", "ecdsa-p256", "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) {
		var rs struct{ R, S *big.Int }
		if err := ssh.Unmarshal(sg.Blob, &rs); err != nil {
			panic(err)
		}
		sg.Blob = append(sshsigtest.LenPrefixed(append([]byte{0}, rs.R.Bytes()...)), sshsigtest.LenPrefixed(append([]byte{0, 0}, rs.S.Bytes()...))...)
	}})
	// An RSA signer's default is SHA-1, which pkg/sshsig refuses.
	sigRow("rsa-sha1", "rsa-2048", "SignatureAlgorithm", sshsigtest.Forgery{})

	for _, k := range []struct{ name, typ string }{{"sk-ed25519", ssh.KeyAlgoSKED25519}, {"sk-ecdsa", ssh.KeyAlgoSKECDSA256}} {
		add(row{id: k.name + "-sha512-authored", msg: msgInterop, build: func(*material) (built, error) {
			s, err := sshsigtest.NewSK(k.typ, 0x01)
			if err != nil {
				return built{}, err
			}
			sig, err := sshsig.Sign(s, signNamespace, []byte(messages[msgInterop]))
			return built{sig: sig, pub: ssh.MarshalAuthorizedKey(s.PublicKey())}, err
		}})
	}
	sk := func(id, typ string, flags byte, reason string, f sshsigtest.Forgery, web bool) {
		add(row{id: "refusal-" + id, reason: reason, build: func(*material) (built, error) {
			s, err := sshsigtest.NewSK(typ, flags)
			if err != nil {
				return built{}, err
			}
			var signer ssh.Signer = s
			if web {
				signer = sshsigtest.WebAuthn{SK: s}
			}
			sig, err := sshsigtest.Forge(signer, signNamespace, []byte(messages[msgRefusal]), f)
			return built{sig: sig, pub: ssh.MarshalAuthorizedKey(s.PublicKey())}, err
		}})
	}
	sk("sk-ecdsa-no-user-presence", ssh.KeyAlgoSKECDSA256, 0x00, "UserPresence", sshsigtest.Forgery{}, false)
	sk("sk-ecdsa-user-verification-without-presence", ssh.KeyAlgoSKECDSA256, 0x04, "UserPresence", sshsigtest.Forgery{}, false)
	sk("sk-ecdsa-byte-after-counter", ssh.KeyAlgoSKECDSA256, 0x01, "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Rest = append(sg.Rest, 0) }}, false)
	sk("sk-ed25519-byte-after-counter", ssh.KeyAlgoSKED25519, 0x01, "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Rest = append(sg.Rest, 0) }}, false)
	sk("sk-ecdsa-no-counter", ssh.KeyAlgoSKECDSA256, 0x01, "Format", sshsigtest.Forgery{SigMutate: func(sg *ssh.Signature) { sg.Rest = sg.Rest[:1] }}, false)
	sk("sk-ecdsa-webauthn-format", ssh.KeyAlgoSKECDSA256, 0x01, "SignatureAlgorithm", sshsigtest.Forgery{}, true)
	return rows
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
