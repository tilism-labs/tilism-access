// Package enrol is the owner's side of enrolling a server: how `host add` learns the host's key, the upload of the host key document and what
// this device keeps of it, and the 1 read of a host's applied-state report ([ReadReport]).
package enrol

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// UploadKeyDoc sends doc, signed as sig, to s as the owner of tenant and returns the record to keep only for a `STORED` or
// `DUPLICATE` verdict, because a kept refused document would become a floor that blocks later ones. Before anything is
// sent, doc must be for tenant and pass [hostreport.CheckReplaces] over kept, so the service sees no call for a document
// this device would not keep. The record carries trust.Head's version and kept's [hosts.KeptKeyDoc.RekeyedAfter].
func UploadKeyDoc(ctx context.Context, sign coordinator.Signer, s *svc.Service, tenant string, trust KeptTrust, kept *hosts.KeptKeyDoc, doc, sig []byte, now time.Time) (*hosts.KeptKeyDoc, error) {
	next, err := hostreport.DecodeKeyDoc(doc)
	if err != nil {
		return nil, fmt.Errorf("the host key document is not one that a reader accepts: %w", err)
	}
	if next.Tenant != tenant {
		return nil, fmt.Errorf("the host key document of %s is for another tenant than this call's, and nothing is sent", next.Host)
	}
	if _, err := checkReplaces(ctx, trust, kept, next, now); err != nil {
		return nil, fmt.Errorf("the host key document of %s is not one to send, and nothing is sent: %w", next.Host, err)
	}
	resp, err := coordinator.PutHostKey(ctx, s, tenant, sign, &ownerv1.PutHostKeyRequest{KeyDoc: &commonv1.Signed{Payload: doc, Sig: sig}})
	switch {
	case coordinator.Unauthenticated(err):
		return nil, coordinator.RefusedToken("the host key document of "+next.Host, "Nothing is kept for it on this device, and enrolling again sends a new one", err)
	case err != nil:
		return nil, fmt.Errorf("the host key document of %s could not be sent, and nothing is kept for it: %w", next.Host, err)
	}
	rec, err := keep(resp, next, doc, sig)
	if err != nil {
		return nil, err
	}
	// The upload proves only this device's own install, not a key change that an earlier read saw, so kept's mark
	// ([hosts.KeptKeyDoc.RekeyedAfter]) stands.
	rec.HeadVersion = trust.Head.Version
	if kept != nil {
		rec.RekeyedAfter = kept.RekeyedAfter
	}
	return rec, nil
}

// WouldKeep refuses a host key document that this device would not keep over kept, under the rule that [UploadKeyDoc] holds
// it to before it sends it. An owner asks it before signing, so that no approval is spent on a document the upload would
// refuse.
func WouldKeep(ctx context.Context, trust KeptTrust, kept *hosts.KeptKeyDoc, doc []byte, now time.Time) error {
	next, err := hostreport.DecodeKeyDoc(doc)
	if err != nil {
		return fmt.Errorf("the host key document is not one that a reader accepts: %w", err)
	}
	if _, err := checkReplaces(ctx, trust, kept, next, now); err != nil {
		return fmt.Errorf("the host key document of %s is not one to sign, and nothing is signed: %w", next.Host, err)
	}
	return nil
}

// keep is the record for next, marked as this device's upload ([hosts.KeptKeyDoc.Uploaded]), when resp says that the service
// holds it, and an error otherwise. The refusal in an error is the schema's enum, so no text of the service reaches the owner.
// A refusal as not newer matches [hostreport.ErrNotNewer].
func keep(resp *ownerv1.PutHostKeyResponse, next hostreport.KeyDoc, doc, sig []byte) (*hosts.KeptKeyDoc, error) {
	verdict := resp.GetVerdict()
	switch {
	case verdict == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		refused := fmt.Errorf("the coordination service refused the host key document of %s with %s, and nothing is kept for it", next.Host, resp.GetRefusal())
		if resp.GetRefusal() == ownerv1.Refusal_REFUSAL_NOT_NEWER {
			return nil, &plainError{refused.Error(), ErrRefusedNotNewer}
		}
		return nil, refused
	case verdict != ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED && verdict != ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE:
		return nil, fmt.Errorf("the coordination service answered the host key document of %s with the verdict %s, which is no answer that this device takes, and nothing is kept for it", next.Host, verdict)
	}
	return &hosts.KeptKeyDoc{Doc: string(doc), Sig: string(sig), Floor: next.TS, Uploaded: true}, nil
}

// KeptTrust is what a kept document is verified under before it counts as held: the head that this device last verified
// and the verifier. The admin keys are derived from Head inside this package, so that no caller can pass other keys.
type KeptTrust struct {
	Verifier sigdoc.Verifier
	Head     policydoc.Doc
}

// errNoKeptTrust is a kept document that reads, to be verified under a [KeptTrust] with no verifier. Taking it as
// unverified would be a fallback, so it is a refusal.
var errNoKeptTrust = errors.New("the host key document that this device kept cannot be verified without a verifier")

// ErrRefusedNotNewer is the coordination service's refusal of a host key document as not newer, and matches
// [hostreport.ErrNotNewer] too. A document that this device refuses as not newer before it sends anything is
// [hostreport.ErrNotNewer] alone, because the service never saw it.
var ErrRefusedNotNewer = fmt.Errorf("enrol: the coordination service refused the host key document as not newer: %w", hostreport.ErrNotNewer)

// ErrNoKept is a host that this device keeps no key document for, which has no report key that this device can trust.
var ErrNoKept = errors.New("enrol: this device keeps no verified key document for the host")

// KeptKey is the report key of host from the key document that this device kept, returned only when kept verifies under the
// admin keys of trust.Head and is for its tenant and host, compared after the verification because unsigned fields are the
// host's and the coordinator's word. No kept document, or a record with only a floor, is [ErrNoKept], an unvouched one
// [ErrKeyDocUnverified], and one for another scope [ErrKeyDocScope].
func KeptKey(ctx context.Context, trust KeptTrust, kept *hosts.KeptKeyDoc, host string) (ssh.PublicKey, error) {
	doc, err := KeptDoc(ctx, trust, kept, host)
	if err != nil {
		return nil, err
	}
	return doc.PublicKey()
}

// KeptDoc is the key document that this device kept for host, read and refused as [KeptKey] reads and refuses it, for a
// caller that needs the document's other fields too.
func KeptDoc(ctx context.Context, trust KeptTrust, kept *hosts.KeptKeyDoc, host string) (hostreport.KeyDoc, error) {
	switch {
	case kept == nil || kept.Doc == "":
		return hostreport.KeyDoc{}, &plainError{"this device keeps no verified key document for " + host + ", so a report from it can't be checked", ErrNoKept}
	case trust.Verifier == nil:
		return hostreport.KeyDoc{}, errNoKeptTrust
	}
	return vouchedKeyDoc(ctx, trust.Verifier, trust.Head, nil, trust.Head.Tenant, host, "the host key document that this device kept for "+host, []byte(kept.Doc), []byte(kept.Sig))
}

// checkReplaces is the one place where this device decides whether it would keep next and whether next is a duplicate. The
// floor is always kept.Floor, but kept.Doc counts only while it verifies under the admin keys of trust.Head, so a document
// whose signer the head removed is trusted for nothing.
func checkReplaces(ctx context.Context, trust KeptTrust, kept *hosts.KeptKeyDoc, next hostreport.KeyDoc, now time.Time) (duplicate bool, err error) {
	var floor *uint64
	var held *hostreport.KeyDoc
	if kept != nil {
		floor = &kept.Floor
		if d, err := hostreport.DecodeKeyDoc([]byte(kept.Doc)); err == nil {
			if d.Host != next.Host || d.Tenant != next.Tenant {
				return false, fmt.Errorf("the host key document that this device kept is for another host or tenant than the new document of %s", next.Host)
			}
			if trust.Verifier == nil {
				return false, errNoKeptTrust
			}
			if _, err := hostreport.VerifyKeyDoc(ctx, trust.Verifier, policydoc.NamespaceKeys(trust.Head), []byte(kept.Doc), []byte(kept.Sig)); err == nil {
				held = &d
			}
		}
	}
	return hostreport.CheckReplaces(floor, held, next, now)
}
