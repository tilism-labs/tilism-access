package auditlog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Head is the payload of a signed head: the hash, seq, tenant and ts of the row that it ends at. TS is in UTC
// microseconds, and Seq and TS are held to 2^53-1 by the canonical form.
type Head struct {
	Hash   string `bundle:"hash"`
	Seq    uint64 `bundle:"seq"`
	Tenant string `bundle:"tenant"`
	TS     uint64 `bundle:"ts"`
}

var headLimits = canon.Limits{MaxBytes: MaxHeadPayload, MaxDepth: 1, MaxKey: 6, MaxString: 64, MaxEntries: 4, MaxValues: 5, MaxHeld: 4 << 10}

var headFields = []field[Head]{
	{"hash", func(h Head) bool { return names.ValidHex32(h.Hash) }},
	{"seq", func(h Head) bool { return h.Seq >= 1 }},
	{"tenant", func(h Head) bool { return names.ValidTenant(h.Tenant) }},
}

func (h Head) validate() error { return checkFields(h, headFields, ErrHeadPayload) }

var headKind = sigdoc.Kind{Package: "auditlog", Namespace: Namespace, MaxBytes: MaxHeadPayload}

// EncodeHead returns h as the payload that a head signs. It refuses an h that [VerifyHead] would refuse to read, with
// [ErrHeadPayload].
func EncodeHead(h Head) ([]byte, error) {
	if err := h.validate(); err != nil {
		return nil, err
	}
	payload, err := canon.Encode(&h)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHeadPayload, err)
	}
	return payload, nil
}

// SignHead returns the payload of h and its armored SSHSIG by s in [Namespace], which are the payload and sig of an
// AuditHead. The caller keeps custody of the audit-head key behind s.
func SignHead(s ssh.Signer, h Head) (payload, sig []byte, err error) {
	if payload, err = EncodeHead(h); err != nil {
		return nil, nil, err
	}
	if sig, err = sshsig.Sign(s, Namespace, payload); err != nil {
		return nil, nil, fmt.Errorf("auditlog: sign the head: %w", err)
	}
	return payload, sig, nil
}

// decodeHead reads a head's payload, which [sigdoc.Verify] hands it only once the signature has verified.
func decodeHead(payload []byte) (Head, error) {
	h, err := canon.DecodeChecked(payload, headLimits, Head.validate)
	switch {
	case err == nil:
		return h, nil
	case errors.Is(err, ErrHeadPayload):
		return Head{}, err
	}
	return Head{}, fmt.Errorf("%w: %w", ErrHeadPayload, err)
}

// VerifyHead verifies that an AuditHead's signature is by 1 of keys in [Namespace] before it reads the payload. A
// key line that is no key or is outside keys, or a signature by another key, is [ErrHeadKey]; another namespace is
// [ErrHeadNamespace]; a payload over [MaxHeadPayload] or not canonical is [ErrHeadPayload]. A head of another tenant
// than tenant is [ErrTenant], so a key the tenants share cannot pass another tenant's head.
func VerifyHead(ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, tenant string, payload, sig []byte, keyLine string) (Head, error) {
	key, err := names.KeyLine(keyLine)
	if err != nil {
		return Head{}, fmt.Errorf("%w: %w", ErrHeadKey, err)
	}
	wire := key.Marshal()
	if !slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), wire) }) {
		return Head{}, fmt.Errorf("%w: the head's key is not 1 of the %d audit-head keys", ErrHeadKey, len(keys))
	}
	h, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{key}, 1, headKind, payload, [][]byte{sig}, decodeHead)
	switch {
	case err == nil && h.Tenant != tenant:
		return Head{}, fmt.Errorf("%w: the head is of tenant %s, and the caller's of %s", ErrTenant, canon.Quote([]byte(h.Tenant)), canon.Quote([]byte(tenant)))
	case err == nil:
		return h, nil
	case errors.Is(err, ErrHeadPayload):
		return Head{}, err
	case errors.Is(err, sshsig.ErrNamespace):
		return Head{}, fmt.Errorf("%w: %w", ErrHeadNamespace, err)
	case errors.Is(err, sshsig.ErrUntrustedKey):
		return Head{}, fmt.Errorf("%w: %w", ErrHeadKey, err)
	case errors.Is(err, canon.ErrLimit):
		return Head{}, fmt.Errorf("%w: %w", ErrHeadPayload, err)
	}
	return Head{}, err
}
