// Package approval makes and checks the certificate that a delegate or the owner signs to approve an agent's request.
// [CheckDelegateCert] and [CheckOwnerCert] accept a certificate only when [Build] or [BuildOwner] would have made it, and
// everything in it comes from the policy head and the verified request, nothing from the coordinator.
package approval

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	// ErrUntrustedKey is a signing key that no delegation of the head lists, or that a delegation other than the caller's
	// lists, or, on the owner's side, that is no admin key of the head. It is answered with `REFUSAL_UNTRUSTED_KEY`.
	ErrUntrustedKey = errors.New("approval: the policy does not trust the signing key for this approval")
	// ErrInvalid is a request that no certificate can be made for, a certificate that [Build] would not make for the head,
	// the request and the signer, or one whose signature does not verify. A request that the delegation may not approve is
	// [policydoc.ErrScope] or [policydoc.ErrExpired] instead.
	ErrInvalid = errors.New("approval: the certificate is not the one that the policy and the request give")
)

var shape = certshape.Shape{Invalid: ErrInvalid}

// Build returns the unsigned certificate that the delegate whose key is signer makes for req, judged at now. req must
// come from [agentdoc.VerifyRequest] under the key that d gives its agent, and is held to tenant, not to d's tenant.
// The caller signs the result with signer's key and then runs [CheckDelegateCert] on it.
func Build(d policydoc.Doc, tenant string, signer ssh.PublicKey, req agentdoc.Request, now time.Time) (*ssh.Certificate, error) {
	delegation, err := delegationOf(d, signer)
	if err != nil {
		return nil, err
	}
	return buildDelegate(d, tenant, delegation, req, now)
}

// BuildOwner returns the unsigned certificate that the owner, signing with signer, an admin key of d, makes for req,
// judged at now. No grant and no delegation's scope is consulted, because the owner may approve what no grant covers;
// the lifetime is held to [policydoc.MaxTTL] and to the end of d. The caller signs the result and then runs
// [CheckOwnerCert] on it.
func BuildOwner(d policydoc.Doc, tenant string, signer ssh.PublicKey, req agentdoc.Request, now time.Time) (*ssh.Certificate, error) {
	if !d.IsAdminKey(signer) {
		return nil, ErrUntrustedKey
	}
	return buildOwner(d, tenant, req, now)
}

func delegationOf(d policydoc.Doc, key ssh.PublicKey) (string, error) {
	delegation, ok := d.DelegationOf(key)
	if !ok {
		return "", ErrUntrustedKey
	}
	return delegation, nil
}

// build is the certificate for req at now once allows has judged its lifetime, which is the only part that the 2 sides
// decide differently.
func build(d policydoc.Doc, tenant string, req agentdoc.Request, now time.Time, allows func(ttl time.Duration) error) (*ssh.Certificate, error) {
	s := certshape.Subject{
		Tenant: req.Tenant, Agent: req.Agent, Host: req.Host, Account: req.Account, Command: req.Command, ID: req.ID, TTL: req.TTL,
	}
	return shape.Make(d, tenant, s, now, allows)
}

func buildDelegate(d policydoc.Doc, tenant, delegation string, req agentdoc.Request, now time.Time) (*ssh.Certificate, error) {
	return build(d, tenant, req, now, func(ttl time.Duration) error {
		return policydoc.DelegateAllows(d, delegation, req.Agent, req.Host, req.Account, req.Command, ttl, now)
	})
}

// buildOwner refuses a lifetime of 0 and an account outside the grammar of [names.ValidAccount], so that a request built
// by hand cannot give the principal a form that no host renders.
func buildOwner(d policydoc.Doc, tenant string, req agentdoc.Request, now time.Time) (*ssh.Certificate, error) {
	return build(d, tenant, req, now, func(ttl time.Duration) error {
		switch {
		case ttl <= 0:
			return fmt.Errorf("%w: the lifetime is 0", ErrInvalid)
		case !names.ValidAccount(req.Account):
			return fmt.Errorf("%w: the account is not an account name", ErrInvalid)
		}
		return nil
	})
}

// CheckDelegateCert accepts cert as the approval of req by the delegation caller, held to be the one whose key signed
// cert, only when cert is what [Build] makes at its issue time. The refusals are [ErrUntrustedKey], [ErrInvalid], and the
// [policydoc.ErrScope] and [policydoc.ErrExpired] of a request that the delegation could not approve.
func CheckDelegateCert(d policydoc.Doc, tenant, caller string, req agentdoc.Request, cert *ssh.Certificate, now time.Time) error {
	if err := shape.Present(cert); err != nil {
		return err
	}
	delegation, err := delegationOf(d, cert.SignatureKey)
	if err != nil {
		return err
	}
	if delegation != caller {
		return ErrUntrustedKey
	}
	return shape.Check(cert, now, func(issued time.Time) (*ssh.Certificate, error) {
		return buildDelegate(d, tenant, delegation, req, issued)
	})
}

// CheckOwnerCert accepts cert as the owner's approval of req only when an admin key of d signed it and it is what [BuildOwner] makes at its issue time. A signing key that
// is no admin key of d is [ErrUntrustedKey]; the other refusals are [ErrInvalid], and [policydoc.ErrScope] for a lifetime over [policydoc.MaxTTL] or an issue time at or
// after d.Expires.
func CheckOwnerCert(d policydoc.Doc, tenant string, req agentdoc.Request, cert *ssh.Certificate, now time.Time) error {
	if err := shape.Present(cert); err != nil {
		return err
	}
	if !d.IsAdminKey(cert.SignatureKey) {
		return ErrUntrustedKey
	}
	return shape.Check(cert, now, func(issued time.Time) (*ssh.Certificate, error) {
		return buildOwner(d, tenant, req, issued)
	})
}
