package wire

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// maxReportPayload is the largest report of any kind, the login report's, and only bounds what sync reads into memory. This package cannot
// import pkg/hostreport or commonv1 (they bring protobuf or x/crypto/ssh into apply), so a test holds it to them.
const maxReportPayload = 448 << 10

const sealedFrame = len(`{"payload":"","sig":""}`)

// SealedCap is the most bytes an outbox report file may have: the largest payload and the largest signature as
// base64, plus the frame.
const SealedCap = (maxReportPayload+2)/3*4 + (maxSig+2)/3*4 + sealedFrame

// Sealed is 1 sealed report file of the outbox: the canonical JSON object {"payload":"<base64>","sig":"<base64>"}.
// Payload is the exact report bytes that apply signed with the host key and Sig is the armored SSHSIG over them, which
// sync posts without reading either.
type Sealed struct {
	Payload []byte
	Sig     []byte
}

// ErrSealed wraps every reason that bytes are not a sealed report. When canon refused them, its sentinel is wrapped too.
var ErrSealed = errors.New("not a sealed report")

type wireSealed struct {
	Payload string `bundle:"payload"`
	Sig     string `bundle:"sig"`
}

var sealedLimits = canon.Limits{MaxBytes: SealedCap, MaxDepth: 1, MaxKey: len("payload"), MaxString: SealedCap,
	MaxEntries: 2, MaxValues: 3, MaxHeld: SealedCap + 4<<10}

// EncodeSealed writes s as the canonical outbox file, in standard base64 with padding. It refuses what ParseSealed
// would refuse, so apply cannot write a report file that sync then refuses.
func EncodeSealed(s Sealed) ([]byte, error) {
	enc := base64.StdEncoding.EncodeToString
	raw, err := canon.Encode(&wireSealed{Payload: enc(s.Payload), Sig: enc(s.Sig)})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSealed, err)
	}
	if _, err := ParseSealed(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// ParseSealed reads an outbox report file strictly: canon's canonical form only, exactly the 2 keys and at most
// SealedCap bytes. It does not look inside the payload or the signature, which the coordinator verifies.
func ParseSealed(raw []byte) (Sealed, error) {
	var w wireSealed
	if _, err := canon.Decode(raw, sealedLimits, &w); err != nil {
		return Sealed{}, fmt.Errorf("%w: %w", ErrSealed, err)
	}
	payload, err := unbase64(w.Payload)
	if err != nil {
		return Sealed{}, fmt.Errorf("%w: payload: %w", ErrSealed, err)
	}
	sig, err := unbase64(w.Sig)
	if err != nil {
		return Sealed{}, fmt.Errorf("%w: sig: %w", ErrSealed, err)
	}
	switch {
	case len(payload) == 0 || len(payload) > maxReportPayload:
		return Sealed{}, fmt.Errorf("%w: a payload of %d bytes, not 1 to %d", ErrSealed, len(payload), maxReportPayload)
	case len(sig) == 0 || len(sig) > maxSig:
		return Sealed{}, fmt.Errorf("%w: a signature of %d bytes, not 1 to %d", ErrSealed, len(sig), maxSig)
	}
	return Sealed{Payload: payload, Sig: sig}, nil
}
