package hostcert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var now = time.Unix(1_900_000_000, 0)

type keyPair struct {
	signer ssh.Signer
	line   string
}

func (k keyPair) pub() ssh.PublicKey { return k.signer.PublicKey() }

func newKey(t testing.TB, name string) keyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess hostcert test key " + name))
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
}

type fixture struct{ a, b, f, h keyPair }

func newFixture(t testing.TB) fixture {
	t.Helper()
	return fixture{a: newKey(t, "a"), b: newKey(t, "b"), f: newKey(t, "f"), h: newKey(t, "h")}
}

func TestCheckHostCertRefusesACertificateThatClientsWouldRefuse(t *testing.T) {
	x := newFixture(t)
	nowSec := uint64(now.Unix()) //nolint:gosec // G115: now is positive
	cert := func(key, signer keyPair, edit func(*ssh.Certificate)) *ssh.Certificate {
		c := &ssh.Certificate{
			Key: key.pub(), Serial: 1, CertType: ssh.HostCert, ValidPrincipals: []string{"s1.example.test"},
			ValidAfter: nowSec - 3600, ValidBefore: nowSec + 3600,
		}
		edit(c)
		if err := c.SignCert(rand.Reader, signer.signer); err != nil {
			t.Fatal(err)
		}
		return c
	}
	line := func(c *ssh.Certificate) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c))) }
	same := func(*ssh.Certificate) {}
	claims := func(c *ssh.Certificate, claimed keyPair) *ssh.Certificate {
		c.SignatureKey = claimed.pub()
		return c
	}
	for _, tc := range []struct {
		name string
		cert string
		want error
	}{
		{name: "this host's key, signed by an admin key, inside its window", cert: line(cert(x.h, x.a, same))},
		{name: "a user certificate", cert: line(cert(x.h, x.a, func(c *ssh.Certificate) { c.CertType = ssh.UserCert })), want: ErrHostCert},
		{name: "another key than the host's", cert: line(cert(x.f, x.a, same)), want: ErrHostCert},
		{name: "signed by a key that is not an admin key", cert: line(cert(x.h, x.f, same)), want: ErrCertSigner},
		{name: "signature of another key than the admin key it names", cert: line(claims(cert(x.h, x.f, same), x.a)), want: ErrHostCert},
		{name: "after its window", cert: line(cert(x.h, x.a, func(c *ssh.Certificate) { c.ValidBefore = nowSec })), want: ErrHostCert},
		{name: "a certificate line that ends in a line break, which is no host_cert field", cert: line(cert(x.h, x.a, same)) + "\n", want: ErrHostCert},
		{name: "not a certificate", cert: x.h.line, want: ErrHostCert},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckHostCert(tc.cert, x.h.pub(), []ssh.PublicKey{x.a.pub(), x.b.pub()}, now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if refused := tc.want != nil; errors.Is(err, ErrHostCert) != refused || errors.Is(err, ErrCertSigner) != errors.Is(tc.want, ErrCertSigner) {
				t.Errorf("error %v, which is ErrHostCert: %v and ErrCertSigner: %v, want %v and %v", err, errors.Is(err, ErrHostCert), errors.Is(err, ErrCertSigner), refused, errors.Is(tc.want, ErrCertSigner))
			}
		})
	}
}
