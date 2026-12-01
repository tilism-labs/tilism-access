package agentdoc

import (
	"bytes"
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
	commitLabel = "tlmaccess-sas-commit-v1"
	codeLabel   = "tlmaccess-sas-code-v1"
)

const NonceSize = 32

const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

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
	if err := checkCodeInputs(tenant, inviteID, device, agentKey, nonce); err != nil {
		return "", err
	}
	return codeOf(FlowAgentInvite, tenant, inviteID, device, agentKey.Marshal(), nonce, nil, nil), nil
}

// DeviceInviteCode is [InviteCode] in the flow device-invite, with the head that the code binds. The new device passes
// the device token's HASH and the approver the hash of its own verified head, so the 2 codes differ when the approver
// holds another head.
func DeviceInviteCode(tenant, inviteID, device string, adminKey ssh.PublicKey, nonce []byte, head string) (string, error) {
	if err := checkCodeInputs(tenant, inviteID, device, adminKey, nonce); err != nil {
		return "", err
	}
	h, err := policydoc.ParseHash(head)
	if err != nil {
		return "", invalid("the head: %v", err)
	}
	return codeOf(FlowDeviceInvite, tenant, inviteID, device, adminKey.Marshal(), nonce, nil, h[:]), nil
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

func checkCodeInputs(tenant, inviteID, device string, key ssh.PublicKey, nonce []byte) error {
	if err := validateIDs(tenant, "invite_id", inviteID); err != nil {
		return err
	}
	if err := checkNonce(nonce); err != nil {
		return err
	}
	switch {
	case !names.ValidAccount(device):
		return refuse(bundle.ErrName, "device %s", quote(device))
	case key == nil:
		return invalid("the code binds the joiner's key, and none was given")
	}
	return nil
}

// codeOf checks nothing, so that a test can hold the formula to the cases of the spec that no caller reaches.
func codeOf(flow Flow, tenant, runID, device string, wire, nonce, answer, head []byte) string {
	sum := sha256.Sum256(codeInput(flow, tenant, runID, device, wire, nonce, answer, head))
	return pairingAlphabet.EncodeToString(sum[:5])
}

func codeInput(flow Flow, tenant, runID, device string, wire, nonce, answer, head []byte) []byte {
	return sasInput(codeLabel, []byte(flow), []byte(tenant), []byte(runID), []byte(device), wire, nonce, answer, head)
}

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
