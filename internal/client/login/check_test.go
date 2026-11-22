package login

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The RSA key is made once, because making one costs a second under the race detector.
var rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func rsaSigner(alg string) ssh.Signer {
	base, err := ssh.NewSignerFromKey(rsaKey())
	if err != nil {
		panic(err)
	}
	algSigner, ok := base.(ssh.AlgorithmSigner)
	if !ok {
		panic("an RSA signer is an AlgorithmSigner")
	}
	s, err := ssh.NewSignerWithAlgorithms(algSigner, []string{alg})
	if err != nil {
		panic(err)
	}
	return s
}

func TestCheckRefusesEveryCertificateThatIsNotTheOneBuilt(t *testing.T) {
	admin, other, loginKey := edSigner(1), edSigner(2), edSigner(3)
	rsaHead := func() policydoc.Doc {
		d := docOf(t, webHosts(), owner("ops", "*"))
		d.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: keyLine(rsaSigner(ssh.KeyAlgoRSASHA256).PublicKey()), Label: "rsa", Kind: "software"})
		return d
	}
	endsInAnHour := func() policydoc.Doc {
		d := docOf(t, webHosts(), owner("ops", "*"))
		d.Expires = epoch.Unix() + 3600
		return d
	}
	tests := []struct {
		name    string
		doc     func() policydoc.Doc
		change  func(c *ssh.Certificate)
		signer  ssh.Signer
		resign  bool // the row keeps the signature of the signer, and sets the signing key to the admin key's
		now     time.Duration
		wantErr error
	}{
		{name: "the certificate that Build made"},
		{name: "the principals in another order", change: func(c *ssh.Certificate) { c.ValidPrincipals = []string{"ops@web2", "ops@db1", "ops@web1"} }},
		// The last one, because the checker of the signature asks for the first, and would refuse a certificate that lacks it.
		{name: "1 principal missing", change: func(c *ssh.Certificate) { c.ValidPrincipals = c.ValidPrincipals[:len(c.ValidPrincipals)-1] }, wantErr: ErrInvalid},
		{name: "1 principal too many", change: func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "root@web1") }, wantErr: ErrInvalid},
		{name: "a principal twice in place of another", change: func(c *ssh.Certificate) { c.ValidPrincipals = []string{"ops@db1", "ops@db1", "ops@web2"} }, wantErr: ErrInvalid},
		{name: "a principal twice besides all of them", change: func(c *ssh.Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "ops@db1") }, wantErr: ErrInvalid},
		{name: "the key ID of an agent", change: func(c *ssh.Certificate) { c.KeyId = "deploy" }, wantErr: ErrInvalid},
		{name: "another key", change: func(c *ssh.Certificate) { c.Key = edSigner(4).PublicKey() }, wantErr: ErrInvalid},
		{name: "a host certificate", change: func(c *ssh.Certificate) { c.CertType = ssh.HostCert }, wantErr: ErrInvalid},
		{name: "a forced command", change: func(c *ssh.Certificate) { c.CriticalOptions = map[string]string{"force-command": "/bin/true"} }, wantErr: ErrInvalid},
		{name: "port forwarding permitted", change: func(c *ssh.Certificate) { c.Extensions["permit-port-forwarding"] = "" }, wantErr: ErrInvalid},
		{name: "no permit-pty", change: func(c *ssh.Certificate) { c.Extensions = map[string]string{} }, wantErr: ErrInvalid},
		{name: "a reserved field", change: func(c *ssh.Certificate) { c.Reserved = []byte{1} }, wantErr: ErrInvalid},
		{name: "a life of 12 hours and 1 second", change: func(c *ssh.Certificate) { c.ValidBefore = c.ValidAfter + 12*3600 + 1 }, wantErr: ErrInvalid},
		{name: "a certificate that ends with the head", doc: endsInAnHour},
		{name: "a certificate that ends 1 second after the head", doc: endsInAnHour, change: func(c *ssh.Certificate) { c.ValidBefore++ }, wantErr: ErrInvalid},
		{name: "a life that ends before it starts", change: func(c *ssh.Certificate) { c.ValidBefore = c.ValidAfter - 1 }, wantErr: ErrInvalid},
		{name: "signed by a key that is no admin key of the head", signer: other, wantErr: ErrInvalid},
		{name: "a signature by another key than the signing key", signer: other, resign: true, wantErr: ErrInvalid},
		{name: "an expired certificate", now: 13 * time.Hour, wantErr: ErrInvalid},
		{name: "an admin key that signs in the SHA-1 form", doc: rsaHead, signer: rsaSigner(ssh.KeyAlgoRSA), wantErr: ErrInvalid},
		{name: "an admin key that signs in the SHA-256 form", doc: rsaHead, signer: rsaSigner(ssh.KeyAlgoRSASHA256)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := docOf(t, webHosts(), owner("ops", "*"))
			if tc.doc != nil {
				doc = tc.doc()
			}
			signingKey := cmpSigner(tc.signer, admin)
			cert, err := Build(doc, loginKey.PublicKey(), signingKey.PublicKey(), epoch, 12*time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(cert)
			}
			if err := cert.SignCert(rand.Reader, signingKey); err != nil {
				t.Fatal(err)
			}
			if tc.resign {
				cert.SignatureKey = admin.PublicKey()
			}
			err = Check(doc, loginKey.PublicKey(), cert, epoch.Add(tc.now))
			if tc.wantErr == nil && err != nil || tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("Check = %v; want an error that is %v", err, tc.wantErr)
			}
		})
	}
}

func cmpSigner(s, fallback ssh.Signer) ssh.Signer {
	if s == nil {
		return fallback
	}
	return s
}

func TestCheckRefusesWhatCannotBeJudged(t *testing.T) {
	admin, loginKey := edSigner(1), edSigner(3)
	doc := docOf(t, webHosts(), owner("ops", "*"))
	unsigned, err := Build(doc, loginKey.PublicKey(), admin.PublicKey(), epoch, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Build(doc, loginKey.PublicKey(), admin.PublicKey(), epoch, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.SignCert(rand.Reader, admin); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		doc  policydoc.Doc
		key  ssh.PublicKey
		cert *ssh.Certificate
		want error
	}{
		{"no certificate", doc, loginKey.PublicKey(), nil, ErrInvalid},
		{"a certificate that was never signed", doc, loginKey.PublicKey(), unsigned, ErrInvalid},
		{"a head that gives the owner no login", docOf(t, webHosts()), loginKey.PublicKey(), signed, ErrNoLogins},
		{"no key to hold it to", doc, nil, signed, ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(tc.doc, tc.key, tc.cert, epoch); !errors.Is(err, tc.want) {
				t.Errorf("Check = %v; want an error that is %v", err, tc.want)
			}
		})
	}
}
