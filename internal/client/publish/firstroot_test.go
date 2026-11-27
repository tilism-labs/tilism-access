package publish

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func caChain(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	type authority struct {
		cert *x509.Certificate
		key  *ecdsa.PrivateKey
	}
	issue := func(parent *authority, tpl *x509.Certificate) authority {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl.SerialNumber, tpl.NotBefore, tpl.NotAfter = big.NewInt(time.Now().UnixNano()), time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
		signer, signKey := tpl, key
		if parent != nil {
			signer, signKey = parent.cert, parent.key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return authority{cert, key}
	}
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	}
	root := issue(nil, ca("publish-test-root"))
	inter := issue(&root, ca("publish-test-intermediate"))
	leaf := issue(&inter, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "publish-test-coordinator"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:    []string{"localhost"},
	})
	return tls.Certificate{Certificate: [][]byte{leaf.cert.Raw, inter.cert.Raw, root.cert.Raw}, PrivateKey: leaf.key}, root.cert
}

func caCoordinator(t *testing.T) (worldOption, *x509.Certificate) {
	t.Helper()
	cert, root := caChain(t)
	return func(o *worldOptions) {
		o.coordinator = func(t *testing.T, anchor []ssh.PublicKey, readKey ssh.PublicKey, verifier *sshsig.OpenSSHVerifier) *coordinatorFake {
			return startCoordinatorWith(t, anchor, readKey, verifier, cert, func(url string) (*svc.Service, error) {
				return svc.FromToken(url, svc.CAPin(root.Raw).String())
			})
		}
	}, root
}

func TestAFirstPublishOfACAPinSignsTheRootThatItsHandshakeVerified(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		keptFirst bool
	}{
		{"a fresh first publish", false},
		{"a kept pair, sent by a second run", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			option, root := caCoordinator(t)
			w := newWorld(t, "", nil, option)
			if tc.keptFirst {
				w.co.downPublish.Store(true)
				if err := w.publish(t); err == nil {
					t.Fatal("the publish against a coordinator that refuses to take a policy succeeded")
				}
				w.co.downPublish.Store(false)
			}
			signed := w.asked(t)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v, want it to send the first policy", err)
			}
			if tc.keptFirst && !slices.Equal(w.asked(t), signed) {
				t.Errorf("the second run signed again: asked %v, was %v", w.asked(t), signed)
			}
			if len(w.co.requests) != 1 {
				t.Fatalf("the coordinator took %d policies, want 1", len(w.co.requests))
			}
			draft, err := policydoc.ParseDraft(w.co.requests[0].GetPolicy().GetObject())
			if err != nil {
				t.Fatal(err)
			}
			want := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
			got := draft.DraftDoc().Services
			if got.CoordinatorRoot != want || got.CoordinatorPin != svc.CAPin(root.Raw).String() || got.CoordinatorPin != w.state(t).CoordinatorPin {
				t.Errorf("the policy's services are %+v, want the root %q beside the pin %s", got, want, svc.CAPin(root.Raw))
			}
		})
	}
}
