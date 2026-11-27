package signer

import (
	"bytes"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const (
	openSealCmd = "open-seal"
	// sealRefused is the start of a helper's refusal of an entry that does not open under its seal key. No other
	// refusal's reason starts with `Seal`.
	sealRefused = "refusing to open this seal: Seal"
	nonceAnswer = "nonce "
)

// OpenSeal asks the helper behind s to open its own entry of seal and returns the entry's reveal nonce, which the caller
// holds to its commitment because a helper's answer is untrusted. The helper's `Seal` refusal wraps [agentdoc.ErrSeal],
// after which the caller cancels the invite. Every other failure is no verdict on the seal.
func OpenSeal(s ssh.Signer, seal []byte, inviteKey string) ([]byte, error) {
	e, err := execOf(s, ErrSealPubUnsupported, "holds one")
	if err != nil {
		return nil, err
	}
	return e.openSeal(secretCapture(), seal, inviteKey)
}

// openSeal clears stdout, a [secretCapture], on every return, so that the capture holds none of the answer after the call.
// os/exec's own buffer keeps an uncleared copy, out of reach, until that memory is reused or the process ends.
func (s *execSigner) openSeal(stdout *capture, seal []byte, inviteKey string) ([]byte, error) {
	defer stdout.wipe()
	line, err := s.line(stdout, frameChunks([][]byte{seal, []byte(inviteKey)}), openSealCmd)
	if helperAnswer(err, sealRefused) == sealRefused {
		return nil, fmt.Errorf("%w: %w", agentdoc.ErrSeal, err)
	}
	if err != nil {
		return nil, err
	}
	return parseNonce(line)
}

// parseNonce reads line in place, makes no copy of it, and clears the 1 encoding that it makes to check the spelling. The
// error never repeats the line, which may hold a nonce.
func parseNonce(line []byte) ([]byte, error) {
	b64, ok := bytes.CutPrefix(line, []byte(nonceAnswer))
	enc := base64.StdEncoding.Strict()
	raw := make([]byte, enc.DecodedLen(len(b64)))
	n, err := enc.Decode(raw, b64)
	raw = raw[:n]
	spelling := make([]byte, enc.EncodedLen(len(raw)))
	enc.Encode(spelling, raw)
	defer clear(spelling)
	if !ok || err != nil || len(raw) != agentdoc.NonceSize || !bytes.Equal(spelling, b64) {
		clear(raw[:cap(raw)])
		return nil, fmt.Errorf("%w: %s answered a line that is not nonce and the standard base64 of %d bytes", ErrHelperOutput, openSealCmd, agentdoc.NonceSize)
	}
	return raw, nil
}
