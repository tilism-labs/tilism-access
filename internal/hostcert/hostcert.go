// Package hostcert decides whether a host certificate is one that clients will accept, and builds the host key document that
// the owner signs for a host. It imports nothing that reaches the network, so that the root-run apply may call it.
package hostcert

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// ErrHostCert is a host certificate that apply must not serve, so it keeps the one it has.
var ErrHostCert = errors.New("hostcert: host certificate refused")

// ErrCertSigner is a host certificate whose signer is not 1 of the admin keys that the caller gave, such as a key that a
// recovery dropped. It says nothing of whether the signature verifies, because the check stops at the signer.
var ErrCertSigner = errors.New("it is signed by a key that is not an admin key")

// CheckHostCert says whether cert may be handed to the renderer: it is 1 host certificate for hostKey, its signature
// verifies under 1 of admins, and now is inside its validity window. A certificate with no principal is refused.
func CheckHostCert(cert string, hostKey ssh.PublicKey, admins []ssh.PublicKey, now time.Time) error {
	c, err := bundle.HostCert(cert)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostCert, err)
	}
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrHostCert, why) }
	if !bytes.Equal(c.Key.Marshal(), hostKey.Marshal()) {
		return refuse("it certifies another key than this host's")
	}
	if !slices.ContainsFunc(admins, func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), c.SignatureKey.Marshal()) }) {
		return fmt.Errorf("%w: %w", ErrHostCert, ErrCertSigner)
	}
	principal := ""
	if len(c.ValidPrincipals) > 0 {
		principal = c.ValidPrincipals[0]
	}
	checker := ssh.CertChecker{Clock: func() time.Time { return now }}
	if err := checker.CheckCert(principal, c); err != nil {
		return refuse(err.Error())
	}
	return nil
}
