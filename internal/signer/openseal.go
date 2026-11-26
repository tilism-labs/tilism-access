package signer

import (
	"encoding/base64"
	"fmt"
	"strings"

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
	line, err := e.run(frameChunks([][]byte{seal, []byte(inviteKey)}), openSealCmd)
	if helperAnswer(err, sealRefused) == sealRefused {
		return nil, fmt.Errorf("%w: %w", agentdoc.ErrSeal, err)
	}
	if err != nil {
		return nil, err
	}
	return parseNonce(line)
}

// parseNonce's error never repeats the line, which may hold a nonce.
func parseNonce(line string) ([]byte, error) {
	b64, ok := strings.CutPrefix(line, nonceAnswer)
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if !ok || err != nil || len(raw) != agentdoc.NonceSize || base64.StdEncoding.EncodeToString(raw) != b64 {
		clear(raw)
		return nil, fmt.Errorf("%w: %s answered a line that is not nonce and the standard base64 of %d bytes", ErrHelperOutput, openSealCmd, agentdoc.NonceSize)
	}
	return raw, nil
}
