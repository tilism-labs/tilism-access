// Package sigdoc is the one path from the bytes of a signed document to its decoded value: the size check, the signature
// check and the decode, in that order, so that a reader cannot decode what no signature covered.
package sigdoc

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Verifier is the part of [sshsig.OpenSSHVerifier] that [Verify] uses. It must be the dual verifier or a gate around
// one, because Verify trusts its answer.
type Verifier interface {
	VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error)
}

var _ Verifier = (*sshsig.OpenSSHVerifier)(nil)

// Kind is the type of document that [Verify] reads: the package that owns it, which a refusal of a signature names, its
// SSHSIG namespace, and the most bytes it may have.
type Kind struct {
	Package   string
	Namespace string
	MaxBytes  int
}

// Verify checks that sigs hold at least need signatures over payload in kind.Namespace by distinct keys of keys, and then
// decodes the verified copy with decode. A payload over kind.MaxBytes is refused with [canon.ErrLimit] before v is
// called, and decode never sees payload, which the caller could change after v read it.
func Verify[T any](ctx context.Context, v Verifier, keys []ssh.PublicKey, need int, kind Kind, payload []byte, sigs [][]byte, decode func([]byte) (T, error)) (T, sshsig.Verified, error) {
	var zero T
	if len(payload) > kind.MaxBytes {
		return zero, sshsig.Verified{}, canon.Refuse(canon.ErrLimit, "%d bytes, over the %d a document in %s may have", len(payload), kind.MaxBytes, kind.Namespace)
	}
	out, err := v.VerifyAll(ctx, keys, kind.Namespace, payload, sigs, need)
	if err != nil {
		return zero, sshsig.Verified{}, fmt.Errorf("%s: signature in %s: %w", kind.Package, kind.Namespace, err)
	}
	doc, err := decode(out.Message())
	if err != nil {
		return zero, sshsig.Verified{}, err
	}
	return doc, out, nil
}

type Candidate struct {
	Namespace string
	Keys      []ssh.PublicKey
}

// VerifyAny checks sigs over raw under each candidate in turn and returns the first check that finds a trusted signer;
// the quorum is the caller's. The error is the first that is not [sshsig.ErrUntrustedKey], or the last candidate's when
// every candidate found no signer, and no candidates at all is ErrUntrustedKey.
func VerifyAny(ctx context.Context, v Verifier, raw []byte, sigs [][]byte, cands []Candidate) (sshsig.Verified, error) {
	err := sshsig.ErrUntrustedKey
	for _, cand := range cands {
		var out sshsig.Verified
		if out, err = v.VerifyAll(ctx, cand.Keys, cand.Namespace, raw, sigs, 1); err == nil || !errors.Is(err, sshsig.ErrUntrustedKey) {
			return out, err
		}
	}
	return sshsig.Verified{}, err
}
