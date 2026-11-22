// Package routinecert makes and checks the certificate that the routine CA signs for an agent's ask. [Check] accepts a
// certificate only when [Build] would have made it, and everything in it comes from the policy head and the verified
// ask, never from the coordinator.
package routinecert

import (
	"bytes"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	// ErrUntrustedKey is a certificate that a key other than the head's routine_ca signed, or a head that has no
	// routine_ca.
	ErrUntrustedKey = errors.New("routinecert: the routine CA of the policy did not sign the certificate")
	// ErrInvalid is an ask that no certificate can be made for, a certificate that [Build] would not make for the head and
	// the ask, or one whose signature does not verify. An ask that no grant covers is [policydoc.ErrScope] instead.
	ErrInvalid = errors.New("routinecert: the certificate is not the one that the policy and the ask give")
)

var shape = certshape.Shape{Invalid: ErrInvalid}

// Build returns the unsigned certificate that the routine CA makes for ask, judged at now; ask must come from
// [agentdoc.VerifyAsk] and is held to the caller's tenant, not d's. The caller signs the result with the key of d's
// routine_ca and then runs [Check] on it. A now at or after d.Expires is [policydoc.ErrScope].
func Build(d policydoc.Doc, tenant string, ask agentdoc.Ask, now time.Time) (*ssh.Certificate, error) {
	s := certshape.Subject{
		Tenant: ask.Tenant, Agent: ask.Agent, Host: ask.Host, Account: ask.Account, Command: ask.Command, ID: ask.ID, TTL: ask.TTL,
	}
	return shape.Make(d, tenant, s, now, func(ttl time.Duration) error {
		return policydoc.RoutineAllows(d, ask.Agent, ask.Host, ask.Account, ask.Command, ttl)
	})
}

// Check accepts cert only as what [Build] makes at its issue time for d and ask, signed by d's routine_ca compared by its wire form. The refusals are [ErrUntrustedKey],
// [ErrInvalid] and the [policydoc.ErrScope] of an ask that no grant covers or whose issue time is not before d.Expires. A certificate that ends later than d.Expires is
// [ErrInvalid].
func Check(d policydoc.Doc, tenant string, ask agentdoc.Ask, cert *ssh.Certificate, now time.Time) error {
	if err := shape.Present(cert); err != nil {
		return err
	}
	ca, err := names.KeyLine(d.RoutineCA)
	if err != nil || !bytes.Equal(ca.Marshal(), cert.SignatureKey.Marshal()) {
		return ErrUntrustedKey
	}
	return shape.Check(cert, now, func(issued time.Time) (*ssh.Certificate, error) {
		return Build(d, tenant, ask, issued)
	})
}
