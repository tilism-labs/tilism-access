// Package fixture makes what a T1 or T3 test hands to a real host: the owner's keys, the enrolment anchor, the first grants
// document, the inbox envelope and the login certificates. Every key is made fresh for the test, and the package never
// reads testvectors/keys.
package fixture

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

func newKey() (ed25519.PrivateKey, ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("fixture: key: %w", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("fixture: key: %w", err)
	}
	return priv, s, nil
}

func NewSigner() (ssh.Signer, error) {
	_, s, err := newKey()
	return s, err
}

// Key is a fresh ed25519 key that a certificate can certify: the signer, whose public half a revocation record can name,
// and the private half that a login presents.
type Key struct {
	ssh.Signer
	priv ed25519.PrivateKey
}

func NewKey() (Key, error) {
	priv, s, err := newKey()
	return Key{Signer: s, priv: priv}, err
}

// Line is the authorized_keys line that names pub, with its newline and no comment, as sync writes it.
func Line(pub ssh.PublicKey) []byte { return ssh.MarshalAuthorizedKey(pub) }

// NewKeyFile makes a fresh ed25519 key and returns its private half as the contents of an OpenSSH key file, and its public
// half.
func NewKeyFile() ([]byte, ssh.PublicKey, error) {
	priv, signer, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, fmt.Errorf("fixture: marshal the key: %w", err)
	}
	return pem.EncodeToMemory(block), signer.PublicKey(), nil
}

// SSHOptions is the ssh client's arguments, up to the destination, for a login with the key file at key and no other: no
// agent, no other identity, no prompt and no host key check. The client reads a certificate beside the key as
// <key>-cert.pub.
func SSHOptions(key string, verbose bool) []string {
	var opts []string
	if verbose {
		opts = append(opts, "-v")
	}
	return append(opts, "-i", key, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null")
}

// Login is what the ssh client needs for a certificate login: the private key and its certificate, which the client
// reads when it sits beside the key as <key>-cert.pub.
type Login struct {
	Key, Cert []byte
}

// Write writes the 2 files into dir, which must exist, as name and name-cert.pub, and returns the path of the key file, which
// is what [SSHOptions] takes.
func (l Login) Write(dir, name string) (string, error) {
	key := filepath.Join(dir, name)
	if err := os.WriteFile(key, l.Key, 0o600); err != nil {
		return "", fmt.Errorf("fixture: %w", err)
	}
	if err := os.WriteFile(key+"-cert.pub", l.Cert, 0o644); err != nil { //nolint:gosec // G306: a certificate is public
		return "", fmt.Errorf("fixture: %w", err)
	}
	return key, nil
}

const (
	// skew is how far before now a certificate starts, and lifetime how long it lasts, so that the container's clock,
	// which is the VM's, is always inside them.
	skew     = 5 * time.Minute
	lifetime = time.Hour
)

// A certificate has no extensions unless it asks, and sshd allows a terminal or a forwarded port only when the line and
// the certificate both do.
const (
	PermitPty            = "permit-pty"
	PermitPortForwarding = "permit-port-forwarding"
)

type certSpec struct {
	key  *Key
	cert *ssh.Certificate
}

type CertOption func(*certSpec)

func Serial(n uint64) CertOption { return func(s *certSpec) { s.cert.Serial = n } }

func KeyID(id string) CertOption { return func(s *certSpec) { s.cert.KeyId = id } }

func Subject(k Key) CertOption { return func(s *certSpec) { s.key = &k } }

func Window(after, before time.Time) CertOption {
	return func(s *certSpec) {
		s.cert.ValidAfter = unix(after)
		s.cert.ValidBefore = unix(before)
	}
}

func Permit(extensions ...string) CertOption {
	return func(s *certSpec) {
		for _, e := range extensions {
			s.cert.Extensions[e] = ""
		}
	}
}

func unix(t time.Time) uint64 { return uint64(t.Unix()) } //nolint:gosec // G115: the clock is after 1970

// Certificate signs a user certificate with ca, naming principal, for a fresh key unless an option gives one. By default it
// is valid from 5 minutes before now to an hour after, with serial 0 and no extensions.
func Certificate(ca ssh.Signer, principal string, now time.Time, opts ...CertOption) (Login, error) {
	s := certSpec{cert: &ssh.Certificate{
		KeyId:           "t1-" + principal,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{principal},
		ValidAfter:      unix(now.Add(-skew)),
		ValidBefore:     unix(now.Add(lifetime)),
		Permissions:     ssh.Permissions{Extensions: map[string]string{}},
	}}
	for _, o := range opts {
		o(&s)
	}
	if s.key == nil {
		k, err := NewKey()
		if err != nil {
			return Login{}, err
		}
		s.key = &k
	}
	s.cert.Key = s.key.PublicKey()
	if err := s.cert.SignCert(rand.Reader, ca); err != nil {
		return Login{}, fmt.Errorf("fixture: sign the certificate for %s: %w", principal, err)
	}
	block, err := ssh.MarshalPrivateKey(s.key.priv, "")
	if err != nil {
		return Login{}, fmt.Errorf("fixture: marshal the key: %w", err)
	}
	return Login{Key: pem.EncodeToMemory(block), Cert: ssh.MarshalAuthorizedKey(s.cert)}, nil
}
