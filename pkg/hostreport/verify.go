package hostreport

import (
	"context"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
)

// A report is signed with the host key in the namespace of its kind, so a signed login report cannot be presented as a
// claim report, which the coordinator counts differently. The key document is signed by the owner and not by the host.
const (
	NamespaceApplied = "tlmaccess-host-report"
	NamespaceLogins  = "tlmaccess-host-logins"
	NamespaceClaims  = "tlmaccess-host-claims"
	NamespaceHostKey = "tlmaccess-host-key"
)

func docKind(namespace string, maxBytes int) sigdoc.Kind {
	return sigdoc.Kind{Package: "hostreport", Namespace: namespace, MaxBytes: maxBytes}
}

// VerifyApplied checks that sig is a signature by host, the key that the owner enrolled for the host, over payload in
// [NamespaceApplied], and then decodes payload. A payload over [MaxAppliedReport] is refused with [bundle.ErrLimit]
// before the verifier is asked, and a signature that fails wraps the verifier's own error.
func VerifyApplied(ctx context.Context, v sigdoc.Verifier, host ssh.PublicKey, payload, sig []byte) (AppliedReport, error) {
	r, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{host}, 1, docKind(NamespaceApplied, MaxAppliedReport), payload, [][]byte{sig}, DecodeApplied)
	return r, err
}

// VerifyLogins is [VerifyApplied] for a login report, in [NamespaceLogins].
func VerifyLogins(ctx context.Context, v sigdoc.Verifier, host ssh.PublicKey, payload, sig []byte) (LoginReport, error) {
	r, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{host}, 1, docKind(NamespaceLogins, MaxLoginReport), payload, [][]byte{sig}, DecodeLogins)
	return r, err
}

// VerifyClaims is [VerifyApplied] for a claim report, in [NamespaceClaims].
func VerifyClaims(ctx context.Context, v sigdoc.Verifier, host ssh.PublicKey, payload, sig []byte) (ClaimReport, error) {
	r, _, err := sigdoc.Verify(ctx, v, []ssh.PublicKey{host}, 1, docKind(NamespaceClaims, MaxClaimReport), payload, [][]byte{sig}, DecodeClaims)
	return r, err
}

// VerifyKeyDoc is [VerifyApplied] for a host key document, in [NamespaceHostKey], with 1 signature by any of admins, so
// that the owner and not the coordinator vouches for a host's key. It asks for 1 signature and not admin_threshold,
// because a host key can only lie about its own host.
func VerifyKeyDoc(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, payload, sig []byte) (KeyDoc, error) {
	d, _, err := sigdoc.Verify(ctx, v, admins, 1, docKind(NamespaceHostKey, MaxKeyDoc), payload, [][]byte{sig}, DecodeKeyDoc)
	return d, err
}
