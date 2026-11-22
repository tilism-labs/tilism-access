package login

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// Check accepts cert as the owner's login certificate for key under the verified head d at now, holding it to the rows that
// [Build] makes, with principals exactly [policydoc.OwnerLogins] of d as a set and a signature by an admin key of d. Every
// refusal wraps [ErrInvalid], except a head that gives no login or too many, which are [ErrNoLogins] and [ErrTooManyLogins].
func Check(d policydoc.Doc, key ssh.PublicKey, cert *ssh.Certificate, now time.Time) error {
	if err := (certshape.Shape{Invalid: ErrInvalid}).Present(cert); err != nil {
		return err
	}
	want, err := ownerLogins(d)
	if err != nil {
		return err
	}
	if key == nil {
		return fmt.Errorf("%w: there is no key to check it for", ErrInvalid)
	}
	// Each row is a field of the login certificate's table. The critical options row backs up the checker's own refusal, so
	// that the rule does not rest on the checker's default.
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"type", cert.CertType == ssh.UserCert},
		{"key", bytes.Equal(cert.Key.Marshal(), key.Marshal())},
		{"key ID", cert.KeyId == policydoc.OwnerLoginKeyID},
		{"principals", SameLogins(cert.ValidPrincipals, want)},
		{"critical options", len(cert.CriticalOptions) == 0},
		{"extensions", maps.Equal(cert.Extensions, extensions())},
		{"reserved field", len(cert.Reserved) == 0},
		{"life", cert.ValidBefore > cert.ValidAfter && cert.ValidBefore-cert.ValidAfter <= uint64(MaxLife/time.Second)},
		// [Build] cuts the end to the head's, so a certificate that outlasts the head is not one that it made.
		{"end", d.Expires > 0 && cert.ValidBefore <= uint64(d.Expires)},
		{"signing key", d.IsAdminKey(cert.SignatureKey)},
	} {
		if !f.ok {
			return fmt.Errorf("%w: its %s is not what the policy gives you", ErrInvalid, f.name)
		}
	}
	if !certshape.SignatureFormatOK(cert) {
		return fmt.Errorf("%w: its signature has the format %s, which a CA of that key does not sign with", ErrInvalid, canon.Quote([]byte(cert.Signature.Format)))
	}
	// CheckCert never asks who the authority is, which is the "signing key" row above. It judges the signature and the time,
	// and wants a principal that the certificate names.
	checker := ssh.CertChecker{Clock: func() time.Time { return now }}
	if err := checker.CheckCert(want[0], cert); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// SameLogins reports whether got, a certificate's principals, are the logins want, which are sorted with none twice. Sorted
// got equals want only then, which also fails for a principal that got lists twice.
func SameLogins(got, want []string) bool {
	return len(got) == len(want) && slices.Equal(slices.Sorted(slices.Values(got)), want)
}
