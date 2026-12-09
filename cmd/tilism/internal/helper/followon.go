package helper

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// followOn is the `sign-publish` that follows an approved `sign-host-certs`: the preimages that the helper signs with
// no prompt and the digest of its chunks.
type followOn struct {
	Preimages [][]byte `json:"preimages"`
	Digest    hash32   `json:"digest"`
}

// hostCertLine is a certificate that the helper signed, as a bundle's `host_cert` spells it. The zero line is spent.
type hostCertLine struct{ keyID, text string }

// followOn builds the follow-on from the request that the owner approved, whose digest is c.Approved, and the DER
// signature of each of its certificates.
func (c *call) followOn() (*followOn, error) {
	q, err := readHostCerts(c.Stdin)
	if err != nil {
		return nil, refusal{"the request is no sign-host-certs request that frames"}
	}
	switch approved := publishDigest(q.r, q.bundles); {
	case !bytes.Equal(approved[:], c.Approved):
		return nil, refusal{"the request is not the one that the owner approved"}
	case len(c.Signatures) != len(q.certs):
		return nil, refusal{fmt.Sprintf("the request has %d certificates and there are %d signatures", len(q.certs),
			len(c.Signatures))}
	}
	lines := make([]hostCertLine, len(q.certs))
	for i, tbs := range q.certs {
		if lines[i] = signedHostCert(tbs, c.Signatures[i]); lines[i].text == "" {
			return nil, refusal{fmt.Sprintf("certificate %d with its signature is not laid out as OpenSSH has it", i)}
		}
	}
	var pairs [][]byte
	for i, raw := range q.bundles {
		msg, ok := withHostCert(raw, lines)
		if !ok {
			return nil, refusal{fmt.Sprintf("bundle %d is no grants document that a host_cert can be added to", i)}
		}
		pairs = append(pairs, sshsig.Preimage(bundle.NamespaceGrants, msg), msg)
	}
	if i := slices.IndexFunc(lines, func(l hostCertLine) bool { return l.text != "" }); i >= 0 {
		return nil, refusal{fmt.Sprintf("certificate %d is for no server of a bundle, or for one that an earlier "+
			"certificate is for", i)}
	}
	out := &followOn{Digest: *publishDigest(q.r, pairs), Preimages: [][]byte{q.r.policy.preimage, q.r.keyList.preimage}}
	for i := 0; i < len(pairs); i += 2 {
		out.Preimages = append(out.Preimages, pairs[i])
	}
	for _, m := range q.r.hostKeys {
		out.Preimages = append(out.Preimages, m.preimage)
	}
	return out, nil
}

// signedHostCert is the certificate of tbs with der, an ECDSA-Sig-Value, as its signature in the SSH encoding of
// ecdsa-sha2-nistp256, or the spent line when that is not 1 certificate in the layout that OpenSSH writes.
func signedHostCert(tbs, der []byte) hostCertLine {
	var rs struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
		return hostCertLine{}
	}
	sig := ssh.Signature{Format: ssh.KeyAlgoECDSA256, Blob: ssh.Marshal(rs)}
	whole := append(slices.Clip(tbs), ssh.Marshal(struct{ S []byte }{ssh.Marshal(sig)})...)
	k, err := ssh.ParsePublicKey(whole)
	cert, ok := k.(*ssh.Certificate)
	if err != nil || !ok || !bytes.Equal(cert.Marshal(), whole) {
		return hostCertLine{}
	}
	return hostCertLine{cert.KeyId, cert.Type() + " " + base64.StdEncoding.EncodeToString(whole)}
}

// withHostCert is the grants document raw with the `host_cert` of the first unspent line for its server added, in
// canonical form, and spends that line. A bundle that no line is for is raw as it came.
func withHostCert(raw []byte, lines []hostCertLine) ([]byte, bool) {
	d, err := bundle.ParseDraft(bundle.KindGrants, raw)
	g, ok := d.DraftGrants()
	if err != nil || !ok {
		return nil, false
	}
	i := slices.IndexFunc(lines, func(l hostCertLine) bool { return l.text != "" && l.keyID == g.Server })
	if i < 0 {
		return raw, true
	}
	if g.HostCert != "" || g.HostCertKeep {
		return nil, false
	}
	g.HostCert, lines[i] = lines[i].text, hostCertLine{}
	_, built, err := bundle.NewGrantsDraft(g)
	return built, err == nil
}
