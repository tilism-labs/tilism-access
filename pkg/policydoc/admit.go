package policydoc

import (
	"bytes"
	"context"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

// Admit verifies at least 1 signature of s under admitting alone before it reads a byte, so that a document's own admin
// keys never admit it. It then parses the verified bytes and verifies s again under admitting and the document's own admin
// keys together, with at least need signatures. A document over [MaxDocument] is [ErrLimit] before any signature is read.
func Admit(ctx context.Context, v sigdoc.Verifier, admitting []ssh.PublicKey, need int, s Signed) (Parsed, error) {
	p, err := verifyUnder(ctx, v, admitting, 1, s)
	if err != nil {
		return Parsed{}, err
	}
	keys := MaySign(admitting, p.Doc())
	if len(keys) == len(admitting) && need == 1 {
		return p, nil
	}
	return verifyUnder(ctx, v, keys, need, s)
}

// MaySign is the keys that may sign d when d follows the head whose [NamespaceKeys] are admitting: admitting, and then
// d's own admin keys that admitting does not hold by wire form. It never edits admitting.
func MaySign(admitting []ssh.PublicKey, d Doc) []ssh.PublicKey {
	added := slices.DeleteFunc(NamespaceKeys(d), func(k ssh.PublicKey) bool { return holdsEncoding(admitting, k) })
	return append(slices.Clip(admitting), added...)
}

// verifyUnder is the one way from signed bytes to a [Parsed] in this package: [sigdoc.Verify] caps the size and checks
// that at least need signatures are by distinct keys of keys, and [Parse] decodes the bytes that were verified.
func verifyUnder(ctx context.Context, v sigdoc.Verifier, keys []ssh.PublicKey, need int, s Signed) (Parsed, error) {
	kind := sigdoc.Kind{Package: "policydoc", Namespace: Namespace, MaxBytes: MaxDocument}
	_, verified, err := sigdoc.Verify(ctx, v, keys, need, kind, s.Doc, s.Sigs, func(b []byte) ([]byte, error) { return b, nil })
	if err != nil {
		return Parsed{}, err
	}
	return Parse(verified)
}

// holdsEncoding reports whether keys holds k by its wire form, as a verifier trusts keys, so a FIDO twin of a key of keys
// is not held.
func holdsEncoding(keys []ssh.PublicKey, k ssh.PublicKey) bool {
	want := k.Marshal()
	return slices.ContainsFunc(keys, func(h ssh.PublicKey) bool { return bytes.Equal(h.Marshal(), want) })
}
