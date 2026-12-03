package agentdoc

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// A change to the payload is a new version, which a reader of version 1 refuses.
const (
	payloadFormat  = "tlmaccess-pair"
	payloadVersion = "1"
)

// MaxPayload is the cap on a scan payload in bytes, which the role swap of a device-invite whose approver's device has 32
// bytes reaches.
const MaxPayload = 143

const payloadSep = ":"

// The field counts of a payload: 7, which ends at CODE, and 8 in the role swap, with SECRET.
const (
	payloadFields     = 7
	swapPayloadFields = 8
)

// Kind is the KIND of a scan payload: a pairing code, or the confirmation code that only device-signin has.
type Kind string

const (
	KindCode    Kind = "code"
	KindConfirm Kind = "confirm"
)

// ErrPayload is a scanned payload that the reader refuses, which counts for nothing, as a typo does, and the reader asks
// again. Every refusal of [ReadPayload] is a [*PayloadError] that wraps it.
var ErrPayload = errors.New("agentdoc: the scan is no pairing code of this run")

// PayloadError is a refusal of [ReadPayload], with what the reader tells the owner. It holds no byte of the payload except
// the DEVICE of step 3, which step 2 has held to the account name grammar.
type PayloadError struct {
	// Step is the step that refused: 1 (size), 2 (form) or 3 (the run).
	Step int
	// ForOtherReader is set at step 2 when the bytes are a well-formed payload with the other count of fields, so that
	// the code is for the other device to scan.
	ForOtherReader bool
	// Device is set at step 3 when the payload's flow, run and kind are the reader's and its DEVICE is not: it is that
	// DEVICE, the device whose code this is. It is never empty then.
	Device string
}

func (e *PayloadError) Error() string {
	switch {
	case e.Step == 1:
		return fmt.Sprintf("%v: it is over %d bytes", ErrPayload, MaxPayload)
	case e.ForOtherReader:
		return fmt.Sprintf("%v: it is the code for the other device to scan", ErrPayload)
	case e.Step == 2:
		return fmt.Sprintf("%v: it is not in the form of a scan payload", ErrPayload)
	case e.Device != "":
		return fmt.Sprintf("%v: it is the code of the device %s", ErrPayload, quote(e.Device))
	}
	return fmt.Sprintf("%v: it is the code of another run or another step", ErrPayload)
}

func (e *PayloadError) Unwrap() error { return ErrPayload }

// Payload writes the scan payload of a code, with code as its 8 characters without the hyphen and, in the role swap, the
// secret. Fields that break the payload's form are refused with [bundle.ErrInvalid], and the error holds none of them.
func Payload(flow Flow, runID, device string, kind Kind, code string, secret *[SwapSecretSize]byte) (string, error) {
	fields := []string{payloadFormat, payloadVersion, string(flow), runID, device, string(kind), code}
	if secret != nil {
		fields = append(fields, hex.EncodeToString(secret[:]))
	}
	if !payloadForm(fields) {
		return "", invalid("the fields of the %s payload are not in the form of a scan payload", quote(string(kind)))
	}
	return strings.Join(fields, payloadSep), nil
}

// PayloadWant is what a reader of a scanned payload expects. Swap is set on the new device in the role swap, which reads
// the approver's payload of 8 fields.
type PayloadWant struct {
	Flow   Flow
	RunID  string
	Device string
	Kind   Kind
	Swap   bool
}

// ReadPayload reads b, the bytes that a QR decoder returned, and returns its CODE, which the caller compares with the
// code that it expects, and in the role swap the secret. It normalizes nothing, and every refusal is a [*PayloadError].
func ReadPayload(b []byte, want PayloadWant) (code string, secret *[SwapSecretSize]byte, err error) {
	if len(b) > MaxPayload {
		return "", nil, &PayloadError{Step: 1}
	}
	fields := strings.Split(string(b), payloadSep)
	count, other := payloadFields, swapPayloadFields
	if want.Swap {
		count, other = other, count
	}
	if len(fields) != count || !payloadForm(fields) {
		return "", nil, &PayloadError{Step: 2, ForOtherReader: len(fields) == other && payloadForm(fields)}
	}
	if Flow(fields[2]) != want.Flow || fields[3] != want.RunID || Kind(fields[5]) != want.Kind {
		return "", nil, &PayloadError{Step: 3}
	}
	if fields[4] != want.Device {
		return "", nil, &PayloadError{Step: 3, Device: fields[4]}
	}
	if want.Swap {
		var s [SwapSecretSize]byte
		if _, err := hex.Decode(s[:], []byte(fields[7])); err != nil {
			return "", nil, &PayloadError{Step: 2}
		}
		secret = &s
	}
	return fields[6], secret, nil
}

// payloadForm reports whether fields are a scan payload of 7 or 8 fields, each in its form. It is the 1 owner of the
// form, for [Payload] and [ReadPayload].
func payloadForm(fields []string) bool {
	if len(fields) != payloadFields && len(fields) != swapPayloadFields {
		return false
	}
	flow, runID, device, kind, code := Flow(fields[2]), fields[3], fields[4], Kind(fields[5]), fields[6]
	switch {
	case fields[0] != payloadFormat || fields[1] != payloadVersion:
		return false
	case flow != FlowDeviceInvite && flow != FlowDeviceSignin:
		return false
	case !names.ValidHex16(runID):
		return false
	case flow == FlowDeviceSignin && device != "", flow == FlowDeviceInvite && !names.ValidAccount(device):
		return false
	case kind != KindCode && (kind != KindConfirm || flow != FlowDeviceSignin):
		return false
	case len(code) != codeLength || !InCodeAlphabet(code):
		return false
	}
	return len(fields) == payloadFields || kind != KindConfirm && names.ValidHex16(fields[7])
}
