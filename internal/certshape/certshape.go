// Package certshape is the certificate shape that pkg/approval and pkg/routinecert share, made by [Shape.Make] and
// compared by [Shape.Check], so that the 2 kinds of certificate cannot drift apart.
package certshape

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// Leeway is how far before the issue time a certificate starts, so that a host whose clock runs behind still accepts it.
const Leeway = 60 * time.Second

type Subject struct {
	Tenant, Agent, Host, Account, Command, ID string
	// TTL is the lifetime in seconds, as the request or the ask gives it.
	TTL uint64
}

// Shape makes and checks the certificates of 1 package. Every refusal of a certificate that cannot be made, or of one that
// is not the one that would be made, wraps Invalid.
type Shape struct {
	Invalid error
}

// Make returns the unsigned certificate for s, issued at now, once allows has judged its lifetime. It clamps valid_before to
// d.Expires, so the certificate never outlives the head that judged it, and refuses with Invalid a subject or head for another
// tenant than tenant. A lifetime over [policydoc.MaxTTL] is [policydoc.ErrScope], refused before it becomes a duration so the
// multiplication cannot wrap.
func (sh Shape) Make(d policydoc.Doc, tenant string, s Subject, now time.Time, allows func(ttl time.Duration) error) (*ssh.Certificate, error) {
	// A tenant that is no ID would let an empty or unparsed s.Tenant equal it, so it is refused before the comparison.
	if !readauth.ValidTenant(tenant) {
		return nil, fmt.Errorf("%w: the coordinator's tenant ID %s is not a UUID", sh.Invalid, canon.Quote([]byte(tenant)))
	}
	if s.Tenant != tenant {
		return nil, fmt.Errorf("%w: the subject is for tenant %s, not the coordinator's tenant", sh.Invalid, canon.Quote([]byte(s.Tenant)))
	}
	if d.Tenant != tenant {
		return nil, fmt.Errorf("%w: the policy is for tenant %s, not the coordinator's tenant", sh.Invalid, canon.Quote([]byte(d.Tenant)))
	}
	if now.Unix() >= d.Expires {
		return nil, fmt.Errorf("certshape: the policy ended at %d: %w", d.Expires, policydoc.ErrScope)
	}
	if s.TTL > policydoc.MaxTTL {
		return nil, fmt.Errorf("certshape: the lifetime is more than %d seconds: %w", policydoc.MaxTTL, policydoc.ErrScope)
	}
	ttl := time.Duration(s.TTL) * time.Second
	if err := allows(ttl); err != nil {
		return nil, err
	}
	// A document that skipped Parse can grant an agent that it does not have. That agent has no key, which KeyLine refuses.
	agent, _ := d.Agents.Get(s.Agent)
	key, err := names.KeyLine(agent.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: the key of agent %s: %w", sh.Invalid, canon.Quote([]byte(s.Agent)), err)
	}
	serial, err := Serial(s.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", sh.Invalid, err)
	}
	validAfter := now.Add(-Leeway).Unix()
	if validAfter < 0 {
		return nil, fmt.Errorf("%w: the clock is before 1970", sh.Invalid)
	}
	// The clock check holds now to 60 seconds after 1970 or later, so d.Expires, which is after now, is positive.
	validBefore := min(uint64(now.Add(ttl).Unix()), uint64(d.Expires)) //nolint:gosec // both are positive, see above
	critical := map[string]string{}
	if agent.From != "" {
		critical["source-address"] = agent.From
	}
	if s.Command != "" {
		critical["force-command"] = s.Command
	}
	return &ssh.Certificate{
		Key:             key,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           s.Agent,
		ValidPrincipals: []string{s.Account + "@" + s.Host},
		ValidAfter:      uint64(validAfter),
		ValidBefore:     validBefore,
		Permissions:     ssh.Permissions{CriticalOptions: critical, Extensions: map[string]string{"permit-pty": ""}},
	}, nil
}

// Serial is the serial of the certificate for the ask or request whose ID is id: the first 8 bytes of the ID as an unsigned
// integer. It refuses an ID that is not 32 lower-case hexadecimal digits and one that starts with 8 zero bytes, since a KRL
// cannot hold serial 0.
func Serial(id string) (uint64, error) {
	if !names.ValidHex16(id) {
		return 0, errors.New("the ID is not 32 lower-case hexadecimal digits")
	}
	// The first 16 digits of an ID that ValidHex16 accepted are lower-case hexadecimal, so the parse cannot fail.
	serial, _ := strconv.ParseUint(id[:16], 16, 64)
	if serial == 0 {
		return 0, errors.New("the first 8 bytes of the ID are 0")
	}
	return serial, nil
}

// Present refuses with Invalid a nil cert, or one without a key, a signing key or a signature. It runs before the
// caller's check of the signer and [Shape.Check].
func (sh Shape) Present(cert *ssh.Certificate) error {
	if cert == nil || cert.Key == nil || cert.SignatureKey == nil || cert.Signature == nil {
		return fmt.Errorf("%w: it has no key, signing key or signature", sh.Invalid)
	}
	return nil
}

// Check accepts cert, which [Shape.Present] passed, when build makes the same certificate, apart from nonce and
// signature, at cert's issue time, which must be no more than 30 seconds ahead of now and 15 minutes behind it. The
// signature must verify in a format that [SignatureFormatOK] accepts, and cert must not have ended at now. A refusal
// of build is returned as it is, and every other refusal wraps Invalid.
func (sh Shape) Check(cert *ssh.Certificate, now time.Time, build func(issued time.Time) (*ssh.Certificate, error)) error {
	// The window runs on valid_after against a clock set back by the leeway, so a valid_after near 2^64 cannot wrap.
	if err := agentdoc.CheckStoredWindow(cert.ValidAfter, now.Add(-Leeway)); err != nil {
		return fmt.Errorf("%w: %w", sh.Invalid, err)
	}
	// Judged at the issue time, because the policy can bound valid_before by a time of its own. Judged at now, a
	// certificate that ends exactly at that bound would fail at any later clock.
	issued := time.Unix(int64(cert.ValidAfter), 0).Add(Leeway) //nolint:gosec // the window above bounds valid_after
	want, err := build(issued)
	if err != nil {
		return err
	}
	if field := differs(want, cert); field != "" {
		return fmt.Errorf("%w: its %s differs", sh.Invalid, field)
	}
	// differs has bound the critical options to want's, so they are the only ones that CheckCert may meet. It refuses an
	// option that is not listed, force-command included.
	if !SignatureFormatOK(cert) {
		return fmt.Errorf("%w: its signature has the format %s, which a CA of that key does not sign with", sh.Invalid, canon.Quote([]byte(cert.Signature.Format)))
	}
	checker := ssh.CertChecker{SupportedCriticalOptions: slices.Collect(maps.Keys(cert.CriticalOptions)), Clock: func() time.Time { return now }}
	if err := checker.CheckCert(want.ValidPrincipals[0], cert); err != nil {
		return fmt.Errorf("%w: %w", sh.Invalid, err)
	}
	return nil
}

// SignatureFormatOK holds a signature to the algorithms that an OpenSSH host accepts from a CA: an RSA key signs with
// SHA-256 or SHA-512, never with `ssh-rsa`, which is SHA-1 and which a host refuses by default. Any other key signs in
// its own algorithm.
func SignatureFormatOK(cert *ssh.Certificate) bool {
	if cert.SignatureKey.Type() == ssh.KeyAlgoRSA {
		return cert.Signature.Format == ssh.KeyAlgoRSASHA256 || cert.Signature.Format == ssh.KeyAlgoRSASHA512
	}
	return cert.Signature.Format == cert.SignatureKey.Type()
}

// differs names the first field of got that is not want's, or returns "" when they are all the same. The nonce, the
// signature and valid_after are not compared, because want was built at the time that got's valid_after gives.
func differs(want, got *ssh.Certificate) string {
	for _, f := range []struct {
		name string
		same bool
	}{
		{"type", got.CertType == want.CertType},
		{"key", bytes.Equal(got.Key.Marshal(), want.Key.Marshal())},
		{"key ID", got.KeyId == want.KeyId},
		{"serial", got.Serial == want.Serial},
		{"principals", slices.Equal(got.ValidPrincipals, want.ValidPrincipals)},
		{"valid_before", got.ValidBefore == want.ValidBefore},
		{"critical options", maps.Equal(got.CriticalOptions, want.CriticalOptions)},
		{"extensions", maps.Equal(got.Extensions, want.Extensions)},
		{"reserved field", len(got.Reserved) == 0},
	} {
		if !f.same {
			return f.name
		}
	}
	return ""
}
