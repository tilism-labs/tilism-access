package keys

import (
	"context"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// CallSigner makes the call tokens that this device's admin key signs, and is their 1 owner on the client: an admin-only
// procedure never uses a read key's [ReadKey.Call]. Each token asks for the key's approval because it covers 1 body, so the
// caller tells the owner what the touch is for first ([State.Asking]).
func (a Admin) CallSigner(ctx context.Context, s State) func(aud, proc string, body []byte) (string, error) {
	return func(aud, proc string, body []byte) (string, error) {
		g, err := a.SigningGate(ctx, s)
		if err != nil {
			return "", err
		}
		payload, err := readauth.CallPayload(g.PublicKey(), aud, proc, body, a.Now())
		if err != nil {
			return "", fmt.Errorf("keys: the call token: %w", err)
		}
		if err := g.Register(readauth.CallNamespace, payload); err != nil {
			return "", err
		}
		sig, err := sshsig.Sign(g, readauth.CallNamespace, payload)
		if err != nil {
			return "", fmt.Errorf("keys: signing the call: %w", err)
		}
		token, err := readauth.AssembleCall(g.PublicKey(), payload, sig)
		if err != nil {
			return "", fmt.Errorf("keys: the call token: %w", err)
		}
		return token, nil
	}
}
