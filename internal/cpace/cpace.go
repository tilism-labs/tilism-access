// Package cpace runs 1 side of the PAKE of a server join, CPace with the suite CPACE-RISTR255-SHA512 and key
// confirmation, where the server is the initiator and the owner's device the responder. K, ISK and mac_key never leave
// a side, no error holds them or PRS, and the package logs nothing.
package cpace

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	"github.com/gtank/ristretto255"
)

var (
	// ErrPoint is the refusal Point: the peer's Y does not decode as an element of ristretto255 (which includes a Y
	// that is not 32 bytes), it is the side's own Y, or K is the identity.
	ErrPoint = errors.New("cpace: the peer's element is refused")
	// ErrConfirm is the refusal Confirm: the peer's tag does not verify.
	ErrConfirm = errors.New("cpace: the peer's confirmation tag does not verify")
	// ErrUsed is a second Finish or Confirm on 1 side, whatever the first's outcome. It guards only that side: spending
	// a code once is the callers' job, because a new side from [Start] or [Respond] with the same PRS is a new guess at
	// it.
	ErrUsed = errors.New("cpace: this side has already taken its peer's message")
)

const (
	prsLen = 5
	sidLen = 16
)

// errBound is a Bound whose PRS or sid is not the profile's length, or whose AD is empty. Under an empty PRS the run
// would be a key exchange that any peer completes.
var errBound = errors.New("cpace: a PRS is not 5 bytes, a sid is not 16 bytes, or an AD is empty")

// ci is the profile's CI. It never goes on the wire, so both sides take it from here rather than from their callers.
var ci = lvCat([]byte("tlmaccess-host-join-v1"), []byte("initiator:server"), []byte("responder:owner"))

type Bound struct {
	PRS []byte
	SID []byte
	AD  []byte
}

// Initiator is the server's side of 1 run. It comes only from [Start], and it takes 1 [Initiator.Finish].
type Initiator struct {
	sid    []byte
	scalar *ristretto255.Scalar
	ownY   []byte
	ownAD  []byte
	used   atomic.Bool
}

// Responder is the owner's device's side of 1 run. It comes only from [Respond], and it takes 1 [Responder.Confirm].
type Responder struct {
	macKey []byte
	peerY  []byte
	peerAD []byte
	used   atomic.Bool
}

// Start begins the server's side of a run with b, whose AD is the offer. It returns the side and Ya, which the server
// sends in message 1. The scalar ya comes from crypto/rand.
func Start(b Bound) (*Initiator, []byte, error) {
	return start(b, rand.Reader)
}

func start(b Bound, random io.Reader) (*Initiator, []byte, error) {
	y, ownY, err := message(b, random)
	if err != nil {
		return nil, nil, err
	}
	i := &Initiator{sid: bytes.Clone(b.SID), scalar: y, ownY: ownY, ownAD: bytes.Clone(b.AD)}
	return i, bytes.Clone(ownY), nil
}

// Respond runs the owner's device's side of a run with b against the server's Ya and its offer adA, and returns the
// side, Yb and Tb for message 2. A Ya that the profile refuses is [ErrPoint], and nothing is sent then.
func Respond(b Bound, ya, adA []byte) (*Responder, []byte, []byte, error) {
	return respond(b, ya, adA, rand.Reader)
}

func respond(b Bound, ya, adA []byte, random io.Reader) (*Responder, []byte, []byte, error) {
	y, ownY, err := message(b, random)
	if err != nil {
		return nil, nil, nil, err
	}
	mk, err := confirmKey(b.SID, y, ownY, ya, transcriptIR(ya, adA, ownY, b.AD))
	if err != nil {
		return nil, nil, nil, err
	}
	r := &Responder{macKey: mk, peerY: bytes.Clone(ya), peerAD: bytes.Clone(adA)}
	return r, ownY, tag(mk, ownY, b.AD), nil
}

// Finish takes the device's Yb, adB and Tb, checks Tb, and only then returns Ta. The caller reads no field of adB
// before Finish returns, and sends Ta only once the answer has passed the server's steps and it holds its pending join.
// A refused Yb is [ErrPoint], a Tb that does not verify is [ErrConfirm], and a second call is [ErrUsed].
func (i *Initiator) Finish(yb, adB, tb []byte) ([]byte, error) {
	if err := spend(&i.used); err != nil {
		return nil, err
	}
	mk, err := i.macKeyWith(yb, adB)
	if err != nil {
		return nil, err
	}
	if err := checkTag(mk, yb, adB, tb); err != nil {
		return nil, err
	}
	return tag(mk, i.ownY, i.ownAD), nil
}

func (i *Initiator) macKeyWith(yb, adB []byte) ([]byte, error) {
	return confirmKey(i.sid, i.scalar, i.ownY, yb, transcriptIR(i.ownY, i.ownAD, yb, adB))
}

// ExpectedTa is the Ta that [Responder.Confirm] accepts, for a device that checks Ta in a later process than the one
// that called [Respond]. Whoever holds it can pass it off as Ta, so a caller keeps only a hash of it.
func (r *Responder) ExpectedTa() []byte {
	if len(r.macKey) == 0 {
		return nil
	}
	return tag(r.macKey, r.peerY, r.peerAD)
}

// Confirm checks the server's Ta. A Ta that does not verify is [ErrConfirm], and a second call is [ErrUsed], whatever
// the first returned.
func (r *Responder) Confirm(ta []byte) error {
	if err := spend(&r.used); err != nil {
		return err
	}
	return checkTag(r.macKey, r.peerY, r.peerAD, ta)
}

func message(b Bound, random io.Reader) (*ristretto255.Scalar, []byte, error) {
	if len(b.PRS) != prsLen || len(b.SID) != sidLen || len(b.AD) == 0 {
		return nil, nil, errBound
	}
	g, err := calculateGenerator(b.PRS, ci, b.SID)
	if err != nil {
		return nil, nil, err
	}
	y, err := sampleScalar(random)
	if err != nil {
		return nil, nil, err
	}
	return y, scalarMult(y, g), nil
}

// confirmKey takes transcript in the roles' order, so that this function holds no role.
func confirmKey(sid []byte, y *ristretto255.Scalar, ownY, peerY, transcript []byte) ([]byte, error) {
	if bytes.Equal(peerY, ownY) {
		return nil, fmt.Errorf("%w: it is this side's own Y", ErrPoint)
	}
	k := scalarMultVfy(y, peerY)
	if isIdentity(k) {
		return nil, fmt.Errorf("%w: it does not decode, or K is the identity", ErrPoint)
	}
	return macKey(sid, isk(sid, k, transcript)), nil
}

// checkTag is [ErrConfirm] unless got is the peer's tag over y and ad under mk, compared in constant time. An empty mk
// is [ErrConfirm] too, because anyone can compute a tag under an empty key.
func checkTag(mk, y, ad, got []byte) error {
	if len(mk) == 0 || !hmac.Equal(tag(mk, y, ad), got) {
		return ErrConfirm
	}
	return nil
}

func spend(used *atomic.Bool) error {
	if !used.CompareAndSwap(false, true) {
		return ErrUsed
	}
	return nil
}
