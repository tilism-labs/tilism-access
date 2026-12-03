package agentdoc

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	commitLabel  = "tlmaccess-sas-commit-v1"
	codeLabel    = "tlmaccess-sas-code-v1"
	confirmLabel = "tlmaccess-sas-confirm-v1"
	swapLabel    = "tlmaccess-sas-swap-v1"
)

const NonceSize = 32

const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const codeLength = 8

var pairingAlphabet = base32.NewEncoding(codeAlphabet).WithPadding(base32.NoPadding)

// Flow names a pairing flow. It is a field of every hash, so that a code or a commitment of 1 flow never meets
// another's.
type Flow string

const (
	FlowAgentInvite  Flow = "agent-invite"
	FlowDeviceInvite Flow = "device-invite"
	FlowDeviceSignin Flow = "device-signin"
)

// ErrCommit is a reveal that does not meet the commitment of the device that it names, which a joiner and the coordinator
// refuse.
var ErrCommit = errors.New("agentdoc: the reveal does not meet the commitment")

// ErrTypo is input that is no pairing code. It counts for nothing: the reader says so and asks again.
var ErrTypo = errors.New("agentdoc: not a pairing code")

// sasInput frames each field by its 4-byte big-endian length, with the label first, so that no 2 field sets give 1
// input.
func sasInput(label string, fields ...[]byte) []byte {
	return frame(append([][]byte{[]byte(label)}, fields...)...)
}

func frame(fields ...[]byte) []byte {
	var b []byte
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // G115: a field is a name, a key or a nonce, and a test's extra is a framed key and head
		b = append(b, f...)
	}
	return b
}

func sas(label string, fields ...[]byte) [sha256.Size]byte {
	return sha256.Sum256(sasInput(label, fields...))
}

// Commitment is the commitment to nonce, as 64 lower-case hex digits of SHA-256 over the label and flow, tenant, runID,
// nonce and extra, each framed by S(). extra is empty in the invite flows and is the framed key and head in
// FlowDeviceSignin.
func Commitment(flow Flow, tenant, runID string, nonce, extra []byte) (string, error) {
	if flow != FlowAgentInvite && flow != FlowDeviceInvite && flow != FlowDeviceSignin {
		return "", invalid("the flow %s is none of the pairing flows", quote(string(flow)))
	}
	if err := validateIDs(tenant, "run_id", runID); err != nil {
		return "", err
	}
	if err := checkNonce(nonce); err != nil {
		return "", err
	}
	if flow != FlowDeviceSignin && len(extra) != 0 {
		return "", invalid("the flow %s has no extra", flow)
	}
	run, err := runField(flow, runID)
	if err != nil {
		return "", err
	}
	sum := sas(commitLabel, []byte(flow), []byte(tenant), run, nonce, extra)
	return hex.EncodeToString(sum[:]), nil
}

// JoinCommitExtra is the extra of a sign-in join's [Commitment], S(wire(joinerKey)) || S(head), with head spelled "sha256:"
// and 64 lower-case hex digits. It is the 1 builder of that extra for the joiner and the coordinator alike.
func JoinCommitExtra(joinerKey ssh.PublicKey, head string) ([]byte, error) {
	if joinerKey == nil {
		return nil, invalid("the joiner's key is missing")
	}
	h, err := policydoc.ParseHash(head)
	if err != nil {
		return nil, invalid("the head: %v", err)
	}
	return frame(joinerKey.Marshal(), h[:]), nil
}

func checkNonce(nonce []byte) error {
	if len(nonce) != NonceSize {
		return invalid("the nonce is %d bytes, and a nonce is %d", len(nonce), NonceSize)
	}
	return nil
}

// runField is the run_id field: the 32 ASCII bytes of the id in the invite flows, and the 16 bytes that its digits
// spell in FlowDeviceSignin.
func runField(flow Flow, runID string) ([]byte, error) {
	if flow == FlowDeviceSignin {
		return hex.DecodeString(runID)
	}
	return []byte(runID), nil
}

// InviteCode is the 8 characters, without the hyphen, that the agent shows and the owner types into the approver in the flow
// agent-invite. agentKey is the key of the join that the approver verified, and nonce is device's reveal E.
func InviteCode(tenant, inviteID, device string, agentKey ssh.PublicKey, nonce []byte) (string, error) {
	a, err := checkCodeArgs(FlowAgentInvite, tenant, inviteID, device, agentKey, nonce, nil, "")
	if err != nil {
		return "", err
	}
	return a.code(), nil
}

// DeviceInviteCode is [InviteCode] in the flow device-invite, with the head that the code binds. The new device passes
// the device token's HASH and the approver the hash of its own verified head, so the 2 codes differ when the approver
// holds another head.
func DeviceInviteCode(tenant, inviteID, device string, adminKey ssh.PublicKey, nonce []byte, head string) (string, error) {
	a, err := checkCodeArgs(FlowDeviceInvite, tenant, inviteID, device, adminKey, nonce, nil, head)
	if err != nil {
		return "", err
	}
	return a.code(), nil
}

// SigninCode is the code of the flow device-signin, which the new device shows and the approver compares. commitNonce is
// the new device's N, answerNonce the approver's E, and head the hash that each side fills the slot with.
func SigninCode(tenant, requestID string, key ssh.PublicKey, commitNonce, answerNonce []byte, head string) (string, error) {
	a, err := checkCodeArgs(FlowDeviceSignin, tenant, requestID, "", key, commitNonce, answerNonce, head)
	if err != nil {
		return "", err
	}
	return a.code(), nil
}

// ConfirmCode is the confirmation code of device-signin, over the inputs of [SigninCode] less the flow and the device,
// under its own label. The approver shows it once the owner's code matched, and the new device compares it.
func ConfirmCode(tenant, requestID string, key ssh.PublicKey, commitNonce, answerNonce []byte, head string) (string, error) {
	a, err := checkCodeArgs(FlowDeviceSignin, tenant, requestID, "", key, commitNonce, answerNonce, head)
	if err != nil {
		return "", err
	}
	return a.confirm(), nil
}

const SwapSecretSize = 16

// SwapProof is the proof that the new device sends in the role swap of a device flow: HMAC-SHA-256 keyed with secret
// over the input of the run's code, with the swap's label in place of the code's. agent-invite has no role swap, so it
// is refused with [bundle.ErrInvalid].
func SwapProof(secret [SwapSecretSize]byte, flow Flow, tenant, runID, device string, key ssh.PublicKey, commitNonce, answerNonce []byte, head string) ([sha256.Size]byte, error) {
	if flow != FlowDeviceInvite && flow != FlowDeviceSignin {
		return [sha256.Size]byte{}, invalid("the flow %s has no role swap", quote(string(flow)))
	}
	a, err := checkCodeArgs(flow, tenant, runID, device, key, commitNonce, answerNonce, head)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return a.swapProof(secret), nil
}

// VerifySwapProof reports whether proof is the [SwapProof] of the approver's own view of the run, comparing in constant
// time. Its errors come from the approver's own inputs, so a caller treats them as its fault and never as the new
// device's.
func VerifySwapProof(proof []byte, secret [SwapSecretSize]byte, flow Flow, tenant, runID, device string, key ssh.PublicKey, commitNonce, answerNonce []byte, head string) (bool, error) {
	want, err := SwapProof(secret, flow, tenant, runID, device, key, commitNonce, answerNonce, head)
	if err != nil {
		return false, err
	}
	return hmac.Equal(proof, want[:]), nil
}

const anchorLabel = "tlmaccess-device-anchor-v1"

// AnchorCheck is the value that the inviting device and the new device's signer both show for a device token, so that
// the owner compares them. It is the first 16 bytes of SHA-256 over the label, inviteHash and head, each framed by S(),
// as 32 lower-case hex digits.
func AnchorCheck(inviteHash [sha256.Size]byte, head string) (string, error) {
	h, err := policydoc.ParseHash(head)
	if err != nil {
		return "", invalid("the head: %v", err)
	}
	sum := sas(anchorLabel, inviteHash[:], h[:])
	return hex.EncodeToString(sum[:16]), nil
}

// codeArgs is the input that the code, the confirmation and the role swap's proof of 1 run are computed over.
// [checkCodeArgs] is the 1 way that an exported function makes one.
type codeArgs struct {
	flow   Flow
	tenant string
	run    []byte
	device string
	wire   []byte
	// commitNonce is the committer's nonce, the approver's E in an invite flow and the new device's N in device-signin.
	commitNonce []byte
	// answerNonce is the approver's E in device-signin, and empty in the invite flows.
	answerNonce []byte
	// head is the 32 bytes of the head's hash in the 2 device flows, and empty in agent-invite.
	head []byte
}

// checkCodeArgs holds the inputs of a code of flow to their rules. A tenant or a device outside its grammar is
// [bundle.ErrName], and any other input that breaks its rule [bundle.ErrInvalid].
func checkCodeArgs(flow Flow, tenant, runID, device string, key ssh.PublicKey, commitNonce, answerNonce []byte, head string) (codeArgs, error) {
	idField := "invite_id"
	if flow == FlowDeviceSignin {
		idField = "request_id"
	}
	if err := validateIDs(tenant, idField, runID); err != nil {
		return codeArgs{}, err
	}
	if err := checkNonce(commitNonce); err != nil {
		return codeArgs{}, err
	}
	switch {
	case flow == FlowDeviceSignin && device != "":
		return codeArgs{}, invalid("a code of %s has no device", flow)
	case flow != FlowDeviceSignin && !names.ValidAccount(device):
		return codeArgs{}, refuse(bundle.ErrName, "device %s", quote(device))
	case key == nil:
		return codeArgs{}, invalid("the code binds the joiner's key, and none was given")
	case flow != FlowDeviceSignin && len(answerNonce) != 0:
		return codeArgs{}, invalid("a code of %s has no answer nonce", flow)
	}
	if flow == FlowDeviceSignin {
		if err := checkNonce(answerNonce); err != nil {
			return codeArgs{}, err
		}
	}
	h, err := codeHead(flow, head)
	if err != nil {
		return codeArgs{}, err
	}
	run, err := runField(flow, runID)
	if err != nil {
		return codeArgs{}, invalid("%s: %v", idField, err)
	}
	return codeArgs{flow: flow, tenant: tenant, run: run, device: device, wire: key.Marshal(), commitNonce: commitNonce, answerNonce: answerNonce, head: h}, nil
}

// codeHead is the head field of a code of flow: none in agent-invite, and in a device flow the 32 bytes of head, in the
// sha256:<hex> spelling. A head that breaks that rule is [bundle.ErrInvalid].
func codeHead(flow Flow, head string) ([]byte, error) {
	if flow == FlowAgentInvite {
		if head != "" {
			return nil, invalid("a code of %s binds no head", flow)
		}
		return nil, nil
	}
	h, err := policydoc.ParseHash(head)
	if err != nil {
		return nil, invalid("the head: %v", err)
	}
	return h[:], nil
}

func (a codeArgs) input(label string) []byte {
	return sasInput(label, []byte(a.flow), []byte(a.tenant), a.run, []byte(a.device), a.wire, a.commitNonce, a.answerNonce, a.head)
}

func (a codeArgs) code() string { return codeText(sha256.Sum256(a.input(codeLabel))) }

// confirmSum is the confirmation code's hash over a, which frames neither the flow nor the device.
func (a codeArgs) confirmSum() [sha256.Size]byte {
	return sas(confirmLabel, []byte(a.tenant), a.run, a.wire, a.commitNonce, a.answerNonce, a.head)
}

func (a codeArgs) confirm() string { return codeText(a.confirmSum()) }

func (a codeArgs) swapProof(secret [SwapSecretSize]byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(a.input(swapLabel))
	return [sha256.Size]byte(mac.Sum(nil))
}

func codeText(sum [sha256.Size]byte) string { return pairingAlphabet.EncodeToString(sum[:5]) }

// InCodeAlphabet reports whether every character of s is in the code alphabet, which is upper case. It is true of an
// empty s, so a caller checks the length itself.
func InCodeAlphabet(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !strings.ContainsRune(codeAlphabet, r) })
}

// ReadCode reads what the owner typed, the bytes of the line without its line ending, and returns the 8 characters to
// compare with a computed code.
func ReadCode(typed []byte) (string, error) { return readCodeOf(typed, 2) }

// readCodeOf reads a typed code of groups groups of 4 characters. It is the 1 reader of every typed code.
func readCodeOf(typed []byte, groups int) (string, error) {
	if slices.ContainsFunc(typed, func(b byte) bool { return b > 0x7f }) {
		return "", ErrTypo
	}
	code := bytes.ToUpper(bytes.Trim(typed, " \t"))
	length := 4 * groups
	if len(code) == length+groups-1 {
		code = dropGroupHyphens(code)
	}
	if len(code) != length || !InCodeAlphabet(string(code)) {
		return "", ErrTypo
	}
	return string(code), nil
}

func dropGroupHyphens(code []byte) []byte {
	kept := make([]byte, 0, len(code))
	for i, b := range code {
		switch {
		case i%5 != 4:
			kept = append(kept, b)
		case b != '-':
			return code
		}
	}
	return kept
}
