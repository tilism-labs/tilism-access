package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/pkg/svc/dial"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCert(t *testing.T, parent *testCert, ca bool) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "cert.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{c, key}
}

func sends(leaf, root *testCert) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{leaf.cert.Raw, root.cert.Raw}, PrivateKey: leaf.key}
}

func TestAnAccountOfACAPinCallsAcrossALeafRotationAndRefusesAnotherRoot(t *testing.T) {
	root, otherRoot := newTestCert(t, nil, true), newTestCert(t, nil, true)
	served := []*tls.Certificate{
		sends(newTestCert(t, root, false), root), sends(newTestCert(t, root, false), root), sends(newTestCert(t, otherRoot, false), otherRoot),
	}
	var step, handled atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handled.Add(1) }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	// GetConfigForClient and not GetCertificate, because the test server adds its own certificate to a config that has none, and a
	// client that sends no server name would be given that one.
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*served[step.Load()]}}, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	acct, err := AccountOf(accountTenant, srv.URL, svc.CAPin(root.cert.Raw).String())
	if err != nil {
		t.Fatal(err)
	}
	for i, wantRefusal := range []bool{false, false, true} {
		step.Store(int32(i))
		s, err := acct.Service()
		if err != nil {
			t.Fatal(err)
		}
		client, err := dial.Client(s)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if wantRefusal != errors.Is(err, dial.ErrPinMismatch) || (err != nil) != wantRefusal {
			t.Errorf("call %d = %v, want a refusal %v, and that refusal to be the pin mismatch", i, err, wantRefusal)
		}
	}
	if handled.Load() != 2 {
		t.Errorf("the handler ran %d times, want 2: the 2 leaves of the pinned root", handled.Load())
	}
}

// A CA pin is 3 bytes longer than a leaf pin, so the audience leaves a URL of at most 112 bytes beside it, against 115 for a
// leaf pin.
func TestACAPinsURLFitsTheAudienceByTheLengthOfThePin(t *testing.T) {
	url := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 113-len("https://")-64)
	for _, tc := range []struct {
		name, pin string
		want      error
	}{
		{"a leaf pin", accountPin, nil},
		{"a CA pin", "ca-sha256:" + strings.Repeat("0", 64), errNotAnAccount},
	} {
		if _, err := AccountOf(accountTenant, url, tc.pin); !errors.Is(err, tc.want) {
			t.Errorf("%s with a URL of %d bytes = %v, want %v", tc.name, len(url), err, tc.want)
		}
	}
}
