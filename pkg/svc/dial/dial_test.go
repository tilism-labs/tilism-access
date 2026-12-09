package dial

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const serviceName = "coord.example.com"

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCert(t *testing.T, parent *authority, ca bool, dns string, notBefore, notAfter time.Time) *authority {
	t.Helper()
	return newCertFor(t, parent, ca, dns, notBefore, notAfter, x509.ExtKeyUsageServerAuth)
}

func newCertFor(t *testing.T, parent *authority, ca bool, dns string, notBefore, notAfter time.Time, use x509.ExtKeyUsage) *authority {
	t.Helper()
	return newCertPadded(t, parent, ca, dns, notBefore, notAfter, use, "")
}

func newCertPadded(t *testing.T, parent *authority, ca bool, dns string, notBefore, notAfter time.Time, use x509.ExtKeyUsage, padding string) *authority {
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
		NotBefore: notBefore, NotAfter: notAfter,
		BasicConstraintsValid: true, IsCA: ca,
		ExtKeyUsage: []x509.ExtKeyUsage{use},
	}
	// A self-signed certificate carries certSign whether or not it is a CA, so that only its basic constraints refuse it
	// as a root.
	if ca || parent == nil {
		tpl.KeyUsage = x509.KeyUsageCertSign
	}
	if padding != "" {
		tpl.Subject.OrganizationalUnit = []string{padding}
	}
	if ip := net.ParseIP(dns); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else if dns != "" {
		tpl.DNSNames = []string{dns}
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
	return &authority{c, key}
}

func valid(t *testing.T, parent *authority, ca bool, dns string) *authority {
	t.Helper()
	return newCert(t, parent, ca, dns, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func pemOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func writtenSize(t *testing.T, c *x509.Certificate) int {
	t.Helper()
	b, err := json.Marshal(pemOf(c))
	if err != nil {
		t.Fatal(err)
	}
	return len(b) - 2
}

// rootWritten makes a self-signed CA whose PEM is between lo and hi bytes as written, by padding its subject. The
// written size steps by 4 or 6, so the range must be 6 wide to hold one.
func rootWritten(t *testing.T, lo, hi int) *authority {
	t.Helper()
	const bound = 60
	const perPad = 2.75
	pad := max(1, int(float64(lo-610)/perPad))
	for range bound {
		root := newCertPadded(t, nil, true, "", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), x509.ExtKeyUsageServerAuth, strings.Repeat("a", pad))
		size := writtenSize(t, root.cert)
		if size >= lo && size <= hi {
			return root
		}
		step := int(float64((lo+hi)/2-size) / perPad)
		if step == 0 {
			step = 1
			if size > hi {
				step = -1
			}
		}
		pad = max(1, pad+step)
	}
	t.Fatalf("no root of %d to %d bytes as written in %d tries", lo, hi, bound)
	return nil
}

func serverCert(leaf *authority, rest ...*authority) tls.Certificate {
	c := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
	for _, r := range rest {
		c.Certificate = append(c.Certificate, r.cert.Raw)
	}
	return c
}

func leafService(t *testing.T, leaf *authority) *svc.Service {
	t.Helper()
	s, err := svc.New("https://"+serviceName+":8443", svc.LeafPin(leaf.cert.Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func caService(t *testing.T, root *authority) *svc.Service {
	t.Helper()
	s, err := svc.New("https://"+serviceName+":8443", svc.CAPin(root.cert.Raw).String(), pemOf(root.cert), "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tokenService(t *testing.T, root *authority) *svc.Service {
	t.Helper()
	s, err := svc.FromToken("https://"+serviceName+":8443", svc.CAPin(root.cert.Raw).String())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type served struct {
	peers []*x509.Certificate
	curve tls.CurveID
	err   error
}

func listen(t *testing.T, cfg *tls.Config) (addr string, got <-chan served) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan served, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				err := tc.HandshakeContext(context.Background())
				cs := tc.ConnectionState()
				ch <- served{cs.PeerCertificates, cs.CurveID, err}
			}()
		}
	}()
	return ln.Addr().String(), ch
}

func handshake(t *testing.T, addr string, cfg *tls.Config) error {
	t.Helper()
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 5 * time.Second}}
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

func isX509[E error](err error) bool {
	var e E
	return errors.As(err, &e)
}

func TestHandshakeAcceptsOnlyTheCertificateThePinNames(t *testing.T) {
	root := valid(t, nil, true, "")
	inter := valid(t, root, true, "")
	leaf := valid(t, inter, false, serviceName)
	otherRoot := valid(t, nil, true, "")
	otherInter := valid(t, otherRoot, true, "")
	unpinnedLeaf := valid(t, otherInter, false, serviceName)
	wrongName := valid(t, inter, false, "elsewhere.example.com")
	selfSigned := valid(t, nil, false, "")
	otherSelfSigned := valid(t, nil, false, "")

	token := tokenService(t, root)
	rotated := valid(t, inter, false, serviceName)
	direct := valid(t, root, false, serviceName)
	rootNamed := valid(t, nil, true, serviceName)
	notCA := valid(t, nil, false, serviceName)
	longRoot := newCert(t, nil, true, "", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	shortLeaf := newCert(t, longRoot, false, serviceName, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	expiredRoot := newCert(t, nil, true, "", time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour))
	underExpiredRoot := valid(t, expiredRoot, false, serviceName)
	clientAuth := newCertFor(t, inter, false, serviceName, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), x509.ExtKeyUsageClientAuth)
	// The 2 roots are the nearest to the cap on each side, as written: a line break of the PEM counts 2 bytes, so a
	// count of the PEM's own length would let the second through.
	fitRoot := rootWritten(t, 8187, 8192)
	fitLeaf := valid(t, fitRoot, false, serviceName)
	bigRoot := rootWritten(t, 8193, 8198)
	bigLeaf := valid(t, bigRoot, false, serviceName)
	var realClock time.Time // the zero time leaves the config's clock alone
	namesBoth := func(err error) bool {
		return errors.Is(err, ErrPinMismatch) &&
			strings.Contains(err.Error(), svc.CAPin(root.cert.Raw).String()) &&
			strings.Contains(err.Error(), svc.CAPin(otherRoot.cert.Raw).String())
	}

	for _, tc := range []struct {
		name    string
		service *svc.Service
		server  tls.Certificate
		maxVer  uint16
		at      time.Time
		check   func(error) bool // nil for a handshake that must succeed
	}{
		{"leaf pin names the certificate sent", leafService(t, selfSigned), serverCert(selfSigned), 0, realClock, nil},
		{"leaf pin, another certificate sent", leafService(t, selfSigned), serverCert(otherSelfSigned), 0, realClock,
			func(err error) bool { return errors.Is(err, ErrPinMismatch) }},
		{"CA pin, leaf and intermediate sent and the root not", caService(t, root), serverCert(leaf, inter), 0, realClock, nil},
		{"CA pin, chain of an unpinned root", caService(t, root), serverCert(unpinnedLeaf, otherInter), 0, realClock,
			isX509[x509.UnknownAuthorityError]},
		{"CA pin, leaf valid for another name", caService(t, root), serverCert(wrongName, inter), 0, realClock,
			isX509[x509.HostnameError]},
		{"service that speaks only TLS 1.2", leafService(t, selfSigned), serverCert(selfSigned), tls.VersionTLS12, realClock,
			func(err error) bool { return strings.Contains(err.Error(), "protocol version") }},
		{"token CA pin, leaf, intermediate and root sent", token, serverCert(leaf, inter, root), 0, realClock, nil},
		{"token CA pin, leaf signed by the root and the root sent", token, serverCert(direct, root), 0, realClock, nil},
		{"token CA pin, rotated leaf under the same root", token, serverCert(rotated, inter, root), 0, realClock, nil},
		{"token CA pin, the root as the only certificate", tokenService(t, rootNamed), serverCert(rootNamed), 0, realClock, nil},
		{"token CA pin, root not sent", token, serverCert(leaf, inter), 0, realClock,
			func(err error) bool { return errors.Is(err, ErrPinMismatch) }},
		{"token CA pin, root changed", token, serverCert(unpinnedLeaf, otherInter, otherRoot), 0, realClock, namesBoth},
		// The leaf chains to a self-signed root that the server sent, and the real root is beside it. Only the
		// certificate that hashes to the pin is a trust anchor.
		{"token CA pin, an attacker's root sent beside the real one", token, serverCert(unpinnedLeaf, otherInter, otherRoot, root), 0, realClock,
			isX509[x509.UnknownAuthorityError]},
		{"token CA pin names an intermediate", tokenService(t, inter), serverCert(leaf, inter), 0, realClock,
			func(err error) bool { return errors.Is(err, ErrPinMismatch) && errors.Is(err, svc.ErrRootInvalid) }},
		// The certificate hashes to the pin, is valid for the name and signed itself with certSign, and Verify would accept
		// it as the only certificate, so only CheckRoot's CA rule refuses it.
		{"token CA pin names a self-signed certificate that is not a CA", tokenService(t, notCA), serverCert(notCA), 0, realClock,
			func(err error) bool { return errors.Is(err, ErrPinMismatch) && errors.Is(err, svc.ErrRootInvalid) }},
		{"token CA pin, leaf valid for another name", token, serverCert(wrongName, inter, root), 0, realClock,
			isX509[x509.HostnameError]},
		{"token CA pin, leaf without server authentication", token, serverCert(clientAuth, inter, root), 0, realClock,
			isX509[x509.CertificateInvalidError]},
		{"token CA pin, root outside its validity period", tokenService(t, expiredRoot), serverCert(underExpiredRoot, expiredRoot), 0, realClock,
			func(err error) bool {
				return errors.Is(err, ErrExpired) && !isX509[x509.CertificateInvalidError](err)
			}},
		{"token CA pin, a root of 8,187 to 8,192 bytes as written", tokenService(t, fitRoot), serverCert(fitLeaf, fitRoot), 0, realClock, nil},
		{"token CA pin, a root of 8,193 to 8,198 bytes as written", tokenService(t, bigRoot), serverCert(bigLeaf, bigRoot), 0, realClock,
			func(err error) bool { return errors.Is(err, svc.ErrRootInvalid) && !errors.Is(err, ErrPinMismatch) }},
		{"token CA pin, leaf outside its validity period at the client's clock", tokenService(t, longRoot), serverCert(shortLeaf, longRoot), 0,
			time.Now().Add(2 * time.Hour),
			func(err error) bool { return errors.Is(err, ErrExpired) && isX509[x509.CertificateInvalidError](err) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scfg := &tls.Config{Certificates: []tls.Certificate{tc.server}, MaxVersion: tc.maxVer}
			addr, _ := listen(t, scfg)
			cfg, err := TLSConfig(tc.service)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.at.IsZero() {
				cfg.Time = func() time.Time { return tc.at }
			}
			err = handshake(t, addr, cfg)
			if tc.check == nil && err != nil {
				t.Fatalf("handshake refused: %v", err)
			}
			if tc.check != nil && (err == nil || !tc.check(err)) {
				t.Fatalf("handshake error = %v, want the refusal this row names", err)
			}
		})
	}
}

func TestHandshakeRootIsTheRootThatStepThreeVerified(t *testing.T) {
	const loopback = "127.0.0.1"
	root := valid(t, nil, true, "")
	inter := valid(t, root, true, "")
	leaf := valid(t, inter, false, loopback)
	otherRoot := valid(t, nil, true, "")
	otherInter := valid(t, otherRoot, true, "")
	unpinnedLeaf := valid(t, otherInter, false, loopback)

	for _, tc := range []struct {
		name   string
		server []*authority // the first is the leaf; nil makes no listener
		want   *authority   // the root that must come back, nil for none
		check  func(error) bool
	}{
		{"base", []*authority{leaf, inter, root}, root, nil},
		{"a stray self-signed CA after the root", []*authority{leaf, inter, root, otherRoot}, root, nil},
		{"an attacker's chain with the real root beside it", []*authority{unpinnedLeaf, otherInter, otherRoot, root}, nil,
			isX509[x509.UnknownAuthorityError]},
		{"a leaf-pinned Service", nil, nil, func(err error) bool { return errors.Is(err, ErrUnset) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var service *svc.Service
			if tc.server == nil {
				service = leafService(t, leaf)
			} else {
				addr, _ := listen(t, &tls.Config{Certificates: []tls.Certificate{serverCert(tc.server[0], tc.server[1:]...)}})
				var err error
				if service, err = svc.FromToken("https://"+addr, svc.CAPin(root.cert.Raw).String()); err != nil {
					t.Fatal(err)
				}
			}
			got, err := HandshakeRoot(t.Context(), service)
			if tc.check == nil && err != nil {
				t.Fatalf("HandshakeRoot refused: %v", err)
			}
			if tc.check != nil && (err == nil || !tc.check(err)) {
				t.Fatalf("HandshakeRoot error = %v, want the refusal this row names", err)
			}
			want := ""
			if tc.want != nil {
				want = pemOf(tc.want.cert)
			}
			if got.PEM() != want {
				t.Fatalf("root = %q, want %q", got.PEM(), want)
			}
		})
	}
}

func TestHandshakeNegotiatesSecP384r1MLKEM1024AndRefusesAnyOtherGroup(t *testing.T) {
	leaf := valid(t, nil, false, serviceName)
	cfg, err := TLSConfig(leafService(t, leaf))
	if err != nil {
		t.Fatal(err)
	}
	for _, curve := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.MLKEM1024} {
		t.Run("refuses "+curve.String(), func(t *testing.T) {
			addr, got := listen(t, &tls.Config{Certificates: []tls.Certificate{serverCert(leaf)}, CurvePreferences: []tls.CurveID{curve}})
			if err := handshake(t, addr, cfg); err == nil {
				t.Fatalf("the handshake with a server that offers only %s passed", curve)
			}
			<-got
		})
	}
	addr, got := listen(t, &tls.Config{Certificates: []tls.Certificate{serverCert(leaf)}, CurvePreferences: KeyExchanges()})
	if err := handshake(t, addr, cfg); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s.err != nil || s.curve != tls.SecP384r1MLKEM1024 {
		t.Fatalf("the server saw %s and error %v, want %s", s.curve, s.err, tls.SecP384r1MLKEM1024)
	}
}

func TestLeafPinChecksTheFirstCertificateAndItsValidityOnly(t *testing.T) {
	pinned := valid(t, nil, false, "")
	other := valid(t, nil, false, "")
	expired := newCert(t, nil, false, "", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	future := newCert(t, nil, false, "", time.Now().Add(time.Hour), time.Now().Add(2*time.Hour))
	for _, tc := range []struct {
		name string
		pin  *authority
		sent []*authority
		want error
	}{
		{"pinned first, others after it", pinned, []*authority{pinned, other, other}, nil},
		{"nothing sent", pinned, nil, ErrNoCertificate},
		{"pinned certificate second", pinned, []*authority{other, pinned}, ErrPinMismatch},
		{"pinned certificate expired", expired, []*authority{expired}, ErrExpired},
		{"pinned certificate not yet valid", future, []*authority{future}, ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := TLSConfig(leafService(t, tc.pin))
			if err != nil {
				t.Fatal(err)
			}
			var cs tls.ConnectionState
			for _, a := range tc.sent {
				cs.PeerCertificates = append(cs.PeerCertificates, a.cert)
			}
			if err := cfg.VerifyConnection(cs); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyConnection = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCAPinRefusesAVerifiedChainThatDoesNotEndAtThePin(t *testing.T) {
	root := valid(t, nil, true, "")
	other := valid(t, nil, true, "")
	cfg, err := TLSConfig(caService(t, root))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		chains [][]*x509.Certificate
		want   error
	}{
		{"chain ending at the pinned root", [][]*x509.Certificate{{other.cert, root.cert}}, nil},
		{"no verified chain", nil, ErrNoCertificate},
		{"chain ending at another root", [][]*x509.Certificate{{root.cert, other.cert}}, ErrPinMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := cfg.VerifyConnection(tls.ConnectionState{VerifiedChains: tc.chains})
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyConnection = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestTokenCAPinRefusesAHandshakeWithNoCertificate(t *testing.T) {
	cfg, err := TLSConfig(tokenService(t, valid(t, nil, true, "")))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("VerifyConnection = %v, want ErrNoCertificate", err)
	}
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTLSConfigRefusesAServiceOrKeyItCannotUse(t *testing.T) {
	pinned := valid(t, nil, false, "")
	whole, another, p256 := ecKey(t, elliptic.P384()), ecKey(t, elliptic.P384()), ecKey(t, elliptic.P256())
	spliced := &ecdsa.PrivateKey{PublicKey: another.PublicKey, D: whole.D} //nolint:staticcheck // SA1019: only D can give one key's scalar the public half of another
	for _, tc := range []struct {
		name string
		s    *svc.Service
		opts []Option
		want error
	}{
		{"no service", nil, nil, ErrUnset},
		{"zero service", &svc.Service{}, nil, ErrUnset},
		{"client key on another curve", leafService(t, pinned), []Option{WithClientKey(p256)}, ErrClientKey},
		{"client key whose halves do not belong together", leafService(t, pinned), []Option{WithClientKey(spliced)}, ErrClientKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := TLSConfig(tc.s, tc.opts...); !errors.Is(err, tc.want) {
				t.Fatalf("TLSConfig = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestClientCertificateCarriesTheSyncKey(t *testing.T) {
	pinned := valid(t, nil, false, "")
	priv := ecKey(t, elliptic.P384())
	pub := &priv.PublicKey
	addr, got := listen(t, &tls.Config{Certificates: []tls.Certificate{serverCert(pinned)}, ClientAuth: tls.RequestClientCert})
	cfg, err := TLSConfig(leafService(t, pinned), WithClientKey(priv))
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, addr, cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s.err != nil || len(s.peers) != 1 {
			t.Fatalf("server saw %d client certificates and error %v", len(s.peers), s.err)
		}
		if k, err := svc.ClientKey(s.peers[0]); err != nil || !k.Equal(pub) {
			t.Fatalf("server read key %v, %v, want the sync key", k, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server saw no connection")
	}
}

func httpService(t *testing.T, h http.Handler) (client *http.Client, dialled <-chan string, serverPort string) {
	t.Helper()
	root := valid(t, nil, true, "")
	leaf := valid(t, root, false, serviceName)
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert(leaf)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := svc.New("https://"+net.JoinHostPort(serviceName, port), svc.CAPin(root.cert.Raw).String(), pemOf(root.cert), "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Client(s)
	if err != nil {
		t.Fatal(err)
	}
	guard, ok := c.Transport.(*originGuard)
	if !ok {
		t.Fatal("Client has no originGuard")
	}
	tr := guard.next
	ch := make(chan string, 8)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ch <- addr
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return c, ch, port
}

func TestClientSpeaksH2AndDialsTheServiceNotAProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	c, dialled, port := httpService(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(serviceName, port)+"/x", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("protocol HTTP/%d, want HTTP/2", resp.ProtoMajor)
	}
	if addr := <-dialled; addr != net.JoinHostPort(serviceName, port) {
		t.Errorf("dialled %q, want the service address", addr)
	}
}

func TestClientReturnsARedirectInsteadOfFollowingIt(t *testing.T) {
	c, _, port := httpService(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(serviceName, port)+"/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status %d, want the 302 itself", resp.StatusCode)
	}
}

func TestClientRefusesARequestForAnotherOriginBeforeDialling(t *testing.T) {
	c, dialled, port := httpService(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, target := range []string{"http://" + net.JoinHostPort(serviceName, port) + "/"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := c.Do(req); !errors.Is(err, ErrOrigin) {
			if err == nil {
				_ = resp.Body.Close()
			}
			t.Errorf("request for %s: err = %v, want ErrOrigin", target, err)
		}
	}
	select {
	case addr := <-dialled:
		t.Errorf("dialled %s for a request that should have been refused", addr)
	default:
	}
}
