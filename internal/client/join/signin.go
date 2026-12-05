package join

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// SigninLife is how long a run of device-signin lasts from its join request's `ts`, by the clock of the side that judges
// it.
const SigninLife = 600 * time.Second

// ConfirmWindow is how long after its join request's `ts` the confirmation step alone may run for a signer that keeps a
// baseline, past the run's [SigninLife]. The signer can read the confirmation only once the approver's publish has landed,
// and co-signers may sign that publish late.
const ConfirmWindow = 86400 * time.Second

var (
	// ErrConfirmDiffers is a well-formed confirmation code that is not the one that this device computes. It counts for
	// nothing, because the new device lets the owner try again until the run ends.
	ErrConfirmDiffers = errors.New("that is not the confirmation code that the other device shows")
	// ErrSigninEnded is an input read at or after the end that its [ConfirmReader] was made with, by this device's clock,
	// after which no confirmation is taken.
	ErrSigninEnded = errors.New("the time of this sign-in join's confirmation has passed")
)

// SigninView is the new device's own view of 1 run of device-signin. Every code, payload and proof of the run is computed from
// it alone, so that no field that the coordination service serves later enters one.
type SigninView struct {
	Tenant    string
	RequestID string
	Key       ssh.PublicKey
	N, E      []byte
	Head      string
}

func (v SigninView) Code() (string, error) {
	return agentdoc.SigninCode(v.Tenant, v.RequestID, v.Key, v.N, v.E, v.Head)
}

// Payload is the scan payload of the 7 fields of code, which the app draws as a QR code. It holds no secret.
func (v SigninView) Payload(code string) (string, error) {
	return agentdoc.Payload(agentdoc.FlowDeviceSignin, v.RequestID, "", agentdoc.KindCode, code, nil)
}

// SwapProof reads scan, the camera's bytes of the approver's role-swap QR code, and returns the proof that ProveJoinRequest
// sends when the code in it is this device's own, compared in constant time. A refused payload is a [*agentdoc.PayloadError]
// and a code that differs is [ErrMismatch]; neither sends anything, and the secret is cleared before it returns.
func (v SigninView) SwapProof(scan []byte) ([32]byte, error) {
	scanned, secret, err := agentdoc.ReadPayload(scan, agentdoc.PayloadWant{Flow: agentdoc.FlowDeviceSignin, RunID: v.RequestID, Kind: agentdoc.KindCode, Swap: true})
	if err != nil {
		return [32]byte{}, err
	}
	if secret == nil {
		return [32]byte{}, errors.New("the role swap's payload holds no secret, so no proof can be made")
	}
	defer clear(secret[:])
	own, err := v.Code()
	if err != nil {
		return [32]byte{}, err
	}
	if subtle.ConstantTimeCompare([]byte(own), []byte(scanned)) != 1 {
		return [32]byte{}, ErrMismatch
	}
	return agentdoc.SwapProof(*secret, agentdoc.FlowDeviceSignin, v.Tenant, v.RequestID, "", v.Key, v.N, v.E, v.Head)
}

// ConfirmReader is the new device's reader of the confirmation code of its run. It keeps no count and holds no pin, because
// the coordination service neither carries nor steers the confirmation, and it takes only the typed line and the camera's
// bytes, because a new device MUST NOT take a confirmation by the role swap or an Approve.
type ConfirmReader struct {
	code      []byte
	requestID string
	end       time.Time
}

// ConfirmReader is the reader of the confirmation code of v, which takes no input at or after end: the run's end
// ([SigninJoinRecord.End]) for the owner's input, and the end of the confirmation's window
// ([SigninJoinRecord.ConfirmEnd]) for a signer's answer.
func (v SigninView) ConfirmReader(end time.Time) (*ConfirmReader, error) {
	code, err := agentdoc.ConfirmCode(v.Tenant, v.RequestID, v.Key, v.N, v.E, v.Head)
	if err != nil {
		return nil, err
	}
	return &ConfirmReader{code: []byte(code), requestID: v.RequestID, end: end}, nil
}

// Match compares typed, the line that the owner typed, with the confirmation in constant time. It returns nil on a match,
// [agentdoc.ErrTypo] for a line that is no code, [ErrConfirmDiffers] for a code that differs, and [ErrSigninEnded] at or after
// the run's end, before it reads anything.
func (c *ConfirmReader) Match(typed []byte, now time.Time) error {
	if err := c.open(now); err != nil {
		return err
	}
	got, err := agentdoc.ReadCode(typed)
	if err != nil {
		return err
	}
	return c.compare(got)
}

// MatchScan is [ConfirmReader.Match] for scan, the bytes that the camera read, unchanged. The run's own code payload, a
// payload of another run and one of 8 fields are each a [*agentdoc.PayloadError].
func (c *ConfirmReader) MatchScan(scan []byte, now time.Time) error {
	if err := c.open(now); err != nil {
		return err
	}
	got, _, err := agentdoc.ReadPayload(scan, agentdoc.PayloadWant{Flow: agentdoc.FlowDeviceSignin, RunID: c.requestID, Kind: agentdoc.KindConfirm})
	if err != nil {
		return err
	}
	return c.compare(got)
}

// open is [ErrSigninEnded] at or after the run's end, and an error for a Confirmation that holds no code.
func (c *ConfirmReader) open(now time.Time) error {
	switch {
	case c == nil || c.code == nil:
		return errors.New("no confirmation code is expected")
	case !now.Before(c.end):
		return ErrSigninEnded
	}
	return nil
}

// compare is, for got, a well-formed code, nil on a match, or [ErrConfirmDiffers].
func (c *ConfirmReader) compare(got string) error {
	if subtle.ConstantTimeCompare([]byte(got), c.code) != 1 {
		return ErrConfirmDiffers
	}
	return nil
}

// Forget clears the expected confirmation, after which every input is refused.
func (c *ConfirmReader) Forget() {
	if c != nil {
		clear(c.code)
		c.code = nil
	}
}

// Format prints that a confirmation is expected, and never the code, in every verb.
func (c *ConfirmReader) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "join.ConfirmReader(code not shown)")
}

// FirstAnswer returns the E that the run holds after reading served: served when the run took none, and taken when served is
// the same bytes. An answer with other bytes than taken ends the run with [ErrSecondAnswer]; answers are public, so they are
// compared plainly.
func FirstAnswer(taken, served []byte) ([]byte, error) {
	switch {
	case taken == nil:
		return served, nil
	case served != nil && !bytes.Equal(taken, served):
		return nil, ErrSecondAnswer
	}
	return taken, nil
}

// ErrSecondAnswer is an answer with other bytes than the one that the run took, which only a coordination service that lies
// serves, because the coordinator stores the first answer and refuses every other.
var ErrSecondAnswer = errors.New("the coordination service served a second answer to this join request, which only a service that lies does, so this device revealed nothing more and stopped showing its code")
