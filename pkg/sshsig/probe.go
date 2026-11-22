package sshsig

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// The probe vector is a FIDO Ed25519 signature with the user-presence flag set, which ssh-keygen -Y verify must accept;
// one too old for -Y verify or sk keys refuses it. The key is a throwaway, and nothing trusts it.
const (
	probeNamespace = "tilism-probe"
	probeMessage   = "tilism ssh-keygen probe"
	probeKey       = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIHoGit4/Mep197NDFANm/XtM/KroLp8X4sanWXI0jR3kAAAABHNzaDo="
	probeSignature = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgegaK3j
8x6nX3s0MUA2b9e0z8qugunxfixqdZcjSNHeQAAAAEc3NoOgAAAAx0aWxpc20tcHJvYmUA
AAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAABA/R
vY8bRd5wF1vbEC4OpKTLXuwUBTEdqFSQ0IdrtGl6KUFv+rtRLiug6GvVSSx1mJQUZZsExt
3PQ9RSG9P0NZBAEAAAAH
-----END SSH SIGNATURE-----
`
)

// probe runs the vector through the second check twice: the signature must be accepted and the same signature over a
// changed message refused with a verdict, so a check that accepts everything fails. A failure while ctx is done is
// [ErrCannotVerify], not [ErrOpenSSHUnsupported].
func (v *OpenSSHVerifier) probe(ctx context.Context) error {
	second, err := v.secondOf()
	if err != nil {
		return err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(probeKey))
	if err != nil {
		return fmt.Errorf("sshsig: probe key: %w", err)
	}
	fail := func(what string, cause error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: probe: %w", ErrCannotVerify, ctxErr)
		}
		return fmt.Errorf("%w: %s %s: %w", ErrOpenSSHUnsupported, second, what, cause)
	}
	if err := second.check(ctx, key, probeNamespace, []byte(probeMessage), []byte(probeSignature)); err != nil {
		return fail("does not accept the probe signature", err)
	}
	err = second.check(ctx, key, probeNamespace, append([]byte(probeMessage), '!'), []byte(probeSignature))
	if errors.Is(err, ErrOpenSSHRefused) {
		return nil
	}
	if err == nil {
		err = errors.New("it accepted")
	}
	return fail("does not refuse a changed message", err)
}
