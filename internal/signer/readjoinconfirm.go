package signer

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrReadJoinConfirmUnsupported is a signer that reads no confirmation of a sign-in join. The caller then reads the
	// code from the owner itself, and the device's admin key never gets a baseline and signs no publish with this
	// helper.
	ErrReadJoinConfirmUnsupported = errors.New("signer: the signer does not read a sign-in join's confirmation")
	// ErrConfirmRefused is a helper that refused `read-join-confirm`. The caller takes no baseline, shows the reason and
	// stops, and never asks the owner for the code after it.
	ErrConfirmRefused = errors.New("signer: the helper refused to read the confirmation")
)

const (
	readJoinConfirmCmd     = "read-join-confirm"
	readJoinConfirmRefused = "refusing to read a confirmation"
)

// JoinConfirm is the stdin of `read-join-confirm`: the signed join Request and its Sig, N, the nonce that the new device
// revealed, E, the answer that it took, and Head, the bytes of the policy that the request's `head` names.
type JoinConfirm struct {
	Request, Sig []byte
	N, E         []byte
	Head         []byte
}

func (c JoinConfirm) stdin() []byte {
	return frameChunks([][]byte{c.Request, frameChunks([][]byte{c.Sig}), c.N, c.E, c.Head})
}

// ReadJoinConfirm has the helper behind s show c's head, read the sign-in join's confirmation code from the owner, and hold
// that head as its anchor; the code comes only from the helper's answer, returned unparsed. A helper's `unknown command` and a
// signer that is not an exec helper are [ErrReadJoinConfirmUnsupported], a refusal is [ErrConfirmRefused], and any other
// failure wraps [ErrHelper] or [ErrHelperOutput].
func ReadJoinConfirm(s ssh.Signer, c JoinConfirm) (string, error) {
	e, err := execOf(s, ErrReadJoinConfirmUnsupported, "reads one")
	if err != nil {
		return "", err
	}
	line, err := e.run(c.stdin(), readJoinConfirmCmd)
	switch helperAnswer(err, unknownCommand, readJoinConfirmRefused) {
	case unknownCommand:
		return "", fmt.Errorf("%w: %w", ErrReadJoinConfirmUnsupported, err)
	case readJoinConfirmRefused:
		return "", fmt.Errorf("%w: %w", ErrConfirmRefused, err)
	}
	switch {
	case err != nil:
		return "", err
	case line == "":
		return "", fmt.Errorf("%w: %s answered no code", ErrHelperOutput, readJoinConfirmCmd)
	}
	return line, nil
}
