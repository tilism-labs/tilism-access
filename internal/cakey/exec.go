package cakey

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

var ErrUnpinned = errors.New("cakey: an exec key needs the public key it is pinned to")

// LoadExec returns the signer of the helper that cmd runs, with no shell. pub is required and pins the CA's key, so a
// swapped helper that answers another key is refused with [signer.ErrPinMismatch].
func LoadExec(ctx context.Context, cmd []string, pub string) (ssh.Signer, error) {
	if pub == "" {
		return nil, ErrUnpinned
	}
	return signer.Load(ctx, signer.Config{Kind: signer.KindExec, Cmd: cmd, Pub: pub})
}
