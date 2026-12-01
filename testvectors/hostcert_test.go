package testvectors

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func TestTheEncoderAddsAHostCertToABundleAsTheHostcertFamilyHoldsIt(t *testing.T) {
	cases, err := Load("hostcert")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("the hostcert family has no case")
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Want != Accept {
				t.Fatalf("the case wants %q; the family holds accepts only", c.Want)
			}
			got, err := withHostCert(c.File("before"), c.File("cert"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, c.File("after")) {
				t.Errorf("the bundle with its host_cert added is\n%s\nand the case holds\n%s", got, c.File("after"))
			}
		})
	}
}

func withHostCert(before, cert []byte) ([]byte, error) {
	draft, err := bundle.ParseDraft(bundle.KindGrants, before)
	if err != nil {
		return nil, err
	}
	g, ok := draft.DraftGrants()
	if !ok {
		return nil, errors.New("the bundle before is no grants document")
	}
	if g.HostCert != "" || g.HostCertKeep {
		return nil, errors.New("the bundle before already says what its host certificate is")
	}
	key, err := ssh.ParsePublicKey(cert)
	if err != nil {
		return nil, err
	}
	if _, ok := key.(*ssh.Certificate); !ok {
		return nil, errors.New("the cert file holds a key that is no certificate")
	}
	g.HostCert = key.Type() + " " + base64.StdEncoding.EncodeToString(cert)
	_, raw, err := bundle.NewGrantsDraft(g)
	return raw, err
}
