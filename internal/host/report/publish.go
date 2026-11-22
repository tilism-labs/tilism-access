//go:build unix

package report

import (
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// Seal signs payload with the host key in the SSHSIG namespace of its report kind and returns the armored signature.
// Apply provides it, because the host key is the apply binary's.
type Seal func(namespace string, payload []byte) (sig []byte, err error)

type outbox interface {
	NextTS(now int64) int64
	WriteApplied(report []byte, nonce string, ts int64) error
	WriteLogins(seq uint64, report []byte) error
	WriteClaims(seq uint64, report []byte) error
}

type Publisher struct {
	Out  outbox
	Seal Seal
}

// Applied builds the applied-state report of in with a fresh nonce and the next ts, seals it and replaces
// outbox/applied.json with it. The caller holds [spool.Spool.LockReports], so that no other writer takes the same ts
// or loses a nonce.
func (p Publisher) Applied(in Applied, now time.Time) error {
	return p.writeApplied(now, func(nonce string, ts uint64) ([]byte, error) { return BuildApplied(in, nonce, ts) })
}

// writeApplied is the only writer of outbox/applied.json: build makes the payload for a fresh nonce and the next ts.
func (p Publisher) writeApplied(now time.Time, build func(nonce string, ts uint64) ([]byte, error)) error {
	nonce, err := spool.NewNonce()
	if err != nil {
		return err
	}
	ts := p.Out.NextTS(now.Unix())
	payload, err := build(nonce, uint64(max(ts, 0)))
	if err != nil {
		return err
	}
	file, err := p.seal(hostreport.NamespaceApplied, payload)
	if err != nil {
		return fmt.Errorf("report: seal applied report: %w", err)
	}
	return p.Out.WriteApplied(file, nonce, ts)
}

func (p Publisher) seal(namespace string, payload []byte) ([]byte, error) {
	sig, err := p.Seal(namespace, payload)
	if err != nil {
		return nil, err
	}
	return wire.EncodeSealed(wire.Sealed{Payload: payload, Sig: sig})
}

// LoginLog seals b and writes it as outbox/logins/SEQ.json in the login namespace or as outbox/claims/SEQ.json in the
// claim namespace, so a claim cannot be replayed as a login. It writes nothing for a [Built] with no payload.
func (p Publisher) LoginLog(b Built) error {
	if b.Payload == nil {
		return nil
	}
	namespace, write := hostreport.NamespaceLogins, p.Out.WriteLogins
	if b.Claims {
		namespace, write = hostreport.NamespaceClaims, p.Out.WriteClaims
	}
	file, err := p.seal(namespace, b.Payload)
	if err != nil {
		return fmt.Errorf("report: seal login log report: %w", err)
	}
	return write(b.Seq, file)
}
