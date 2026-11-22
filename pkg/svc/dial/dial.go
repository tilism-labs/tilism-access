// Package dial builds the TLS client with which the CLI and tlmaccess-syncd reach a [svc.Service]. A connection is TLS
// 1.3 only, accepts only the certificates the Service's pin names and fails closed, and offers a [WithClientKey] key
// only after the pin has passed.
package dial

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// Contract failures, which callers test with errors.Is. A CA-pinned service whose chain fails Go's own verification
// surfaces as a *tls.CertificateVerificationError that wraps the x509 error.
var (
	// ErrUnset is a nil or zero Service.
	ErrUnset = errors.New("dial: no service")
	// ErrNoCertificate is a handshake with no peer certificate, or no verified chain.
	ErrNoCertificate = errors.New("dial: service sent no certificate")
	// ErrPinMismatch is a service certificate or chain that is not the one the pin names.
	ErrPinMismatch = errors.New("dial: service does not match the pin")
	// ErrExpired is a pinned leaf certificate outside its validity period.
	ErrExpired = errors.New("dial: service certificate is outside its validity period")
	// ErrOrigin is a request from [Client] to anything but the service's own https origin.
	ErrOrigin = errors.New("dial: request is not for the service")
	// ErrClientKey is a client key that is not a full ed25519 private key.
	ErrClientKey = errors.New("dial: bad client key")
)

// clientCertSkew is how far before now the client certificate begins, so a service clock a few minutes behind still
// accepts it.
const (
	clientCertLife = 24 * time.Hour
	clientCertSkew = 10 * time.Minute
)

type Option func(*options)

type options struct{ clientKey ed25519.PrivateKey }

// WithClientKey presents a self-signed client certificate of key when the service asks for one. A rotated key takes
// effect on the next handshake, because the certificate is made then and never stored.
func WithClientKey(key ed25519.PrivateKey) Option { return func(o *options) { o.clientKey = key } }

// TLSConfig is the one way to get a configuration for s. It returns a new config each call and never one that accepts
// an unpinned certificate.
func TLSConfig(s *svc.Service, opts ...Option) (*tls.Config, error) {
	if s == nil || s.URL() == "" {
		return nil, ErrUnset
	}
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: s.ServerName(),
		// Connect streams need h2. A long-poll fallback runs on http/1.1.
		NextProtos: []string{"h2", "http/1.1"},
	}
	pin := s.Pin()
	if pin.IsCA() {
		pool := x509.NewCertPool()
		pool.AddCert(s.Root())
		cfg.RootCAs = pool
		// Go's verification, against a pool of one root, is the first guard, and this check backs it up on the same
		// property.
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return checkChains(pin, cs) }
	} else {
		// A leaf pin has no chain for Go to verify, so the check below is the only guard and must be set: a config that
		// skips verification and has no VerifyConnection accepts anything.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return checkLeaf(pin, cs, now(cfg)) }
	}
	if o.clientKey != nil {
		if err := checkKey(o.clientKey); err != nil {
			return nil, err
		}
		key := o.clientKey
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := ClientCertificate(key, now(cfg))
			return &c, err
		}
	}
	return cfg, nil
}

func now(cfg *tls.Config) time.Time {
	if cfg.Time != nil {
		return cfg.Time()
	}
	return time.Now()
}

// checkLeaf accepts a handshake whose first certificate, and only it, is the pinned one and is inside its validity
// period. Whatever else the service sends is never read: a hash over every certificate sent, or over any one of them,
// would let a service pass with a chain it chose around the pinned certificate.
func checkLeaf(pin svc.Pin, cs tls.ConnectionState, at time.Time) error {
	if len(cs.PeerCertificates) == 0 {
		return ErrNoCertificate
	}
	leaf := cs.PeerCertificates[0]
	if !pin.Matches(leaf.Raw) {
		return fmt.Errorf("%w: pin %s, service sent %s", ErrPinMismatch, pin, svc.LeafPin(leaf.Raw))
	}
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return fmt.Errorf("%w: valid %s to %s", ErrExpired, leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkChains accepts a handshake only if Go verified a chain, and every chain it verified ends at the pinned root.
func checkChains(pin svc.Pin, cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 {
		return ErrNoCertificate
	}
	for _, chain := range cs.VerifiedChains {
		if len(chain) == 0 || !pin.Matches(chain[len(chain)-1].Raw) {
			return fmt.Errorf("%w: a verified chain does not end at %s", ErrPinMismatch, pin)
		}
	}
	return nil
}

// ClientCertificate is the self-signed certificate of key that a sync daemon presents, valid for 24 hours from 10
// minutes before at, for client authentication only. It has only a fixed common name, because the service reads the key
// and nothing else.
func ClientCertificate(key ed25519.PrivateKey, at time.Time) (tls.Certificate, error) {
	if err := checkKey(key); err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("dial: serial number: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "tlmaccess-sync"},
		NotBefore:    at.Add(-clientCertSkew),
		NotAfter:     at.Add(clientCertLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("dial: client certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// checkKey refuses a key of the wrong length and one whose public half is not the one its seed makes, which would give
// a certificate that names a key the holder cannot sign for.
func checkKey(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize || !key.Equal(ed25519.NewKeyFromSeed(key.Seed())) {
		return fmt.Errorf("%w: want a whole ed25519 private key", ErrClientKey)
	}
	return nil
}

// Client is an HTTP client that reaches only s, pinned as TLSConfig describes. A request for any other scheme, host or
// port, or one that carries userinfo, fails with [ErrOrigin] before anything is dialled. It ignores proxy environment
// variables, does not follow redirects, and sets no overall timeout, so callers set one.
func Client(s *svc.Service, opts ...Option) (*http.Client, error) {
	cfg, err := TLSConfig(s, opts...)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &originGuard{service: s, next: &http.Transport{
			TLSClientConfig:     cfg,
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type originGuard struct {
	service *svc.Service
	next    *http.Transport
}

func (g *originGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.service.HasOrigin(req.URL) {
		if req.Body != nil {
			_ = req.Body.Close() // a RoundTripper closes the body on every path
		}
		return nil, ErrOrigin
	}
	return g.next.RoundTrip(req)
}

func (g *originGuard) CloseIdleConnections() { g.next.CloseIdleConnections() }
