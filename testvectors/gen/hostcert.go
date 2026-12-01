package main

import (
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/testvectors"
)

const hostCertFamily = "hostcert"

const hostCertCaseID = "grants-add-host-cert"

// rfc6979Signer signs as RFC 6979 does, whatever reader it is handed, so that a certificate it signs is the same on every
// run.
type rfc6979Signer struct{ ssh.Signer }

func (s rfc6979Signer) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.Signer.Sign(nil, data)
}

func (g *gen) hostCertCases() ([]*rec, error) {
	k, err := g.newSignerKit()
	if err != nil {
		return nil, err
	}
	helper, err := g.helperSigner()
	if err != nil {
		return nil, err
	}
	_, _, next := k.firstAndNextPolicy()
	without := k.grants(next)
	cert := k.hostCert(helper)
	with := without
	with.HostCert = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	before, after := k.bundle(without).Msg, k.bundle(with).Msg
	if k.err != nil {
		return nil, k.err
	}
	files := map[string]string{"before": hostCertCaseID + "/before.json", "cert": hostCertCaseID + "/cert.bin", "after": hostCertCaseID + "/after.json"}
	g.writes[hostCertFamily+"/"+files["before"]] = before
	g.writes[hostCertFamily+"/"+files["cert"]] = cert.Marshal()
	g.writes[hostCertFamily+"/"+files["after"]] = after
	return []*rec{{id: hostCertCaseID, source: testvectors.SourceAuthored, want: testvectors.Accept, files: files}}, nil
}

func (g *gen) helperSigner() (ssh.Signer, error) {
	priv, _, err := g.readKey("ecdsa-p256")
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("the key ecdsa-p256: %w", err)
	}
	return rfc6979Signer{s}, nil
}
