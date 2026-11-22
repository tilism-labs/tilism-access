package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type recorder struct {
	ssh.Signer
	got []byte
}

func (r *recorder) Sign(rd io.Reader, data []byte) (*ssh.Signature, error) {
	r.got = bytes.Clone(data)
	return r.Signer.Sign(rd, data)
}

func zeroNonce() io.Reader { return bytes.NewReader(make([]byte, 32)) }

func newUserCert(key ssh.PublicKey) *ssh.Certificate {
	return &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
}

func testSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type scribbler struct{ ssh.Signer }

func (s scribbler) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	data[0] ^= 1
	return s.Signer.Sign(r, data)
}

func (s scribbler) SignMessage(data, msg []byte) (*ssh.Signature, error) {
	data[0] ^= 1
	msg[0] ^= 1
	return s.Signer.Sign(rand.Reader, data)
}

func TestTheGateSignsACopyOfTheBytesItChecked(t *testing.T) {
	inner := testSigner(t)
	rec := &recorder{Signer: inner}
	if err := newUserCert(inner.PublicKey()).SignCert(zeroNonce(), rec); err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	tests := []struct {
		name      string
		data, msg []byte
		run       func(g *Gate, data, msg []byte) error
	}{
		{"Sign", rec.got, nil, func(g *Gate, data, _ []byte) error {
			if err := g.RegisterCert(data); err != nil {
				return err
			}
			_, err := g.Sign(rand.Reader, data)
			return err
		}},
		{"SignMessage", sshsig.Preimage(testNamespace, msg), msg, func(g *Gate, data, msg []byte) error {
			if err := g.Register(testNamespace, msg); err != nil {
				return err
			}
			_, err := g.SignMessage(data, msg)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantData, wantMsg := bytes.Clone(tc.data), bytes.Clone(tc.msg)
			if err := tc.run(New(scribbler{inner}), tc.data, tc.msg); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tc.data, wantData) || !bytes.Equal(tc.msg, wantMsg) {
				t.Error("the signer was handed the caller's slice, which the caller can edit after the check")
			}
		})
	}
}

func TestARegisteredCertificateIsSignedByTheGate(t *testing.T) {
	inner := testSigner(t)
	rec := &recorder{Signer: inner}
	if err := newUserCert(inner.PublicKey()).SignCert(zeroNonce(), rec); err != nil {
		t.Fatal(err)
	}
	g := New(inner)
	if err := g.RegisterCert(rec.got); err != nil {
		t.Fatal(err)
	}
	cert := newUserCert(inner.PublicKey())
	if err := cert.SignCert(zeroNonce(), g); err != nil {
		t.Fatalf("SignCert through the gate: %v", err)
	}
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool {
		return bytes.Equal(k.Marshal(), inner.PublicKey().Marshal())
	}}
	if err := checker.CheckCert("alice", cert); err != nil {
		t.Errorf("the certificate that the gate signed does not verify: %v", err)
	}
}

func TestTheGateRefusesBadCertificateRegistrationsAndSignatures(t *testing.T) {
	inner := testSigner(t)
	rec := &recorder{Signer: inner}
	if err := newUserCert(inner.PublicKey()).SignCert(zeroNonce(), rec); err != nil {
		t.Fatal(err)
	}
	tbs := rec.got
	oneByteOff := bytes.Clone(tbs)
	oneByteOff[len(oneByteOff)/2] ^= 1
	userauth := ssh.Marshal(struct {
		Session               []byte
		Type                  byte
		User, Service, Method string
	}{[]byte("session-id"), 50, "alice", "ssh-connection", "publickey"})
	sign := func(g *Gate, data []byte) error {
		_, err := g.Sign(rand.Reader, data)
		return err
	}
	tests := []struct {
		name string
		run  func(t *testing.T, g *Gate) error
		want error
	}{
		{"an unregistered certificate", func(t *testing.T, g *Gate) error {
			return sign(g, tbs)
		}, ErrNotRegistered},
		{"a second spend of a registered certificate", func(t *testing.T, g *Gate) error {
			if err := g.RegisterCert(tbs); err != nil {
				t.Fatal(err)
			}
			if err := sign(g, tbs); err != nil {
				t.Fatalf("the first spend: %v", err)
			}
			return sign(g, tbs)
		}, ErrNotRegistered},
		{"a registered certificate spent as an SSHSIG message", func(t *testing.T, g *Gate) error {
			if err := g.RegisterCert(tbs); err != nil {
				t.Fatal(err)
			}
			_, err := g.SignMessage(tbs, tbs)
			return err
		}, ErrNotRegistered},
		{"a registered SSHSIG message spent as a certificate", func(t *testing.T, g *Gate) error {
			if err := g.Register(testNamespace, tbs); err != nil {
				t.Fatal(err)
			}
			return sign(g, sshsig.Preimage(testNamespace, tbs))
		}, ErrNotRegistered},
		{"bytes 1 byte off a registered certificate", func(t *testing.T, g *Gate) error {
			if err := g.RegisterCert(tbs); err != nil {
				t.Fatal(err)
			}
			return sign(g, oneByteOff)
		}, ErrNotRegistered},
		{"an SSHSIG preimage registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert(sshsig.Preimage(testNamespace, tbs))
		}, ErrNotCertificate},
		{"SSHSIG followed by junk registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert([]byte("SSHSIG junk"))
		}, ErrNotCertificate},
		{"a preimage in namespace a@b registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert(sshsig.Preimage("a@b", tbs))
		}, ErrNotCertificate},
		{"empty bytes registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert(nil)
		}, ErrNotCertificate},
		{"an ssh userauth payload registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert(userauth)
		}, ErrNotCertificate},
		{"a plain public key registered as a certificate", func(t *testing.T, g *Gate) error {
			return g.RegisterCert(inner.PublicKey().Marshal())
		}, ErrNotCertificate},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(t, New(inner)); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestConcurrentSignsOfOneRegisteredCertificateGetOneSignature(t *testing.T) {
	const callers = 16
	inner := testSigner(t)
	rec := &recorder{Signer: inner}
	if err := newUserCert(inner.PublicKey()).SignCert(zeroNonce(), rec); err != nil {
		t.Fatal(err)
	}
	g := New(inner)
	if err := g.RegisterCert(rec.got); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var signed atomic.Int32
	for range callers {
		wg.Go(func() {
			if _, err := g.Sign(rand.Reader, rec.got); err == nil {
				signed.Add(1)
			}
		})
	}
	wg.Wait()
	if got := signed.Load(); got != 1 {
		t.Errorf("%d of %d concurrent signs of 1 registration succeeded, want exactly 1", got, callers)
	}
}
