package enrol

import (
	"cmp"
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
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ErrNoKeyDoc is a coordination service that holds no key document for the host. A caller shows it as a host that was
// never enrolled at the service, and never reads it as a clean report.
var ErrNoKeyDoc = errors.New("enrol: the coordination service holds no key document for the host")

// ErrCallFailed is a call to the coordination service that failed, for a key document or for a report, as against a document
// that arrived and did not verify. A caller shows it as a host that could not be read.
var ErrCallFailed = errors.New("enrol: the call to the coordination service failed")

// CallError is a failed call to the coordination service, which matches [ErrCallFailed] and [CallError.Err]. Err is the
// service's own error, the 1 part of the text whose words are not this device's, so that a caller clips and quotes it alone.
type CallError struct {
	What string
	Err  error
}

func (e *CallError) Error() string   { return e.What + " could not be read: " + e.Err.Error() }
func (e *CallError) Unwrap() []error { return []error{ErrCallFailed, e.Err} }

// VerifyError is a key document or report that did not pass a check of this device's: What names the check in the device's
// own words, and Err is the cause, which a caller shows alone. Kind, when set, is the sentinel that names the check, such as
// [ErrKeyDocUnverified].
type VerifyError struct {
	What string
	Kind error
	Err  error
}

func (e *VerifyError) Error() string { return e.What + ": " + e.Err.Error() }

func (e *VerifyError) Unwrap() []error {
	if e.Kind == nil {
		return []error{e.Err}
	}
	return []error{e.Kind, e.Err}
}

// ErrKeyDocUnverified is a key document that does not verify under the head's admin keys, whether its signer never was one,
// the head has since removed it, or the document is malformed. The head does not vouch for it, and it says nothing else.
var ErrKeyDocUnverified = errors.New("enrol: the key document does not verify under the head's admin keys")

// ErrKeyDocUncounted is the [ErrKeyDocUnverified] of a document that verifies under 1 of [KeyDocRead.Dropped] and under no
// admin key of the head. A caller may read it only as "the head vouches for nothing in this document".
var ErrKeyDocUncounted = fmt.Errorf("%w: its signer is an admin key that the head dropped", ErrKeyDocUnverified)

// ErrKeyDocScope is a key document, verified under the head's admin keys, that is for another tenant or host than the one
// asked for. The coordinator files documents by host, and only the signed fields say what a document is for.
var ErrKeyDocScope = errors.New("enrol: the key document is for another tenant or host than the one asked for")

// KeyDocRead is what [ReadKeyDoc] reads with: Head and Verifier come from the publisher's FollowHead, so that no word of
// the coordination service decides who may sign. Dropped only tells a document that does not verify apart as
// [ErrKeyDocUncounted] and never makes one count.
type KeyDocRead struct {
	Service      *svc.Service
	Tenant, Host string
	Read         coordinator.Signer
	Verifier     sigdoc.Verifier
	Head         policydoc.Doc
	Kept         *hosts.KeptKeyDoc
	Dropped      []ssh.PublicKey
	Now          time.Time
}

// ReadKeyDoc returns, with the record to keep, the key document that the service holds for r.Host, only when an admin key
// of r.Head signed it for r.Tenant and r.Host. None held is [ErrNoKeyDoc], unverified is [ErrKeyDocUnverified] or
// [ErrKeyDocUncounted] when 1 of r.Dropped signed it, another scope is [ErrKeyDocScope], and not newer than r.Kept's floor
// is [hostreport.ErrNotNewer]. A document r.Kept already holds returns r.Kept itself, so its floor can never fall.
func ReadKeyDoc(ctx context.Context, r KeyDocRead) (hostreport.KeyDoc, *hosts.KeptKeyDoc, error) {
	entry, ok, err := coordinator.GetHostKey(ctx, r.Service, r.Tenant, r.Read, r.Host)
	switch {
	case err != nil:
		return hostreport.KeyDoc{}, nil, &CallError{What: "the host key document of " + r.Host, Err: err}
	case !ok:
		return hostreport.KeyDoc{}, nil, fmt.Errorf("%s: %w", r.Host, ErrNoKeyDoc)
	}
	payload, sig := entry.GetPayload(), entry.GetSig()
	next, err := vouchedKeyDoc(ctx, r.Verifier, r.Head, r.Dropped, r.Tenant, r.Host, "the host key document that the service holds for "+r.Host, payload, sig)
	if err != nil {
		return hostreport.KeyDoc{}, nil, err
	}
	duplicate, err := checkReplaces(ctx, KeptTrust{Verifier: r.Verifier, Head: r.Head}, r.Kept, next, r.Now)
	if err != nil {
		return hostreport.KeyDoc{}, nil, &VerifyError{What: "the host key document of " + r.Host + " is not one to keep", Err: err}
	}
	// A duplicate is a document that r.Kept holds and that still verifies, so r.Kept is non-nil here and keeps its own
	// signature and floor.
	if duplicate {
		return next, r.Kept, nil
	}
	rec := &hosts.KeptKeyDoc{Doc: string(payload), Sig: string(sig), Floor: next.TS, HeadVersion: r.Head.Version}
	if r.Kept != nil {
		rec.RekeyedAfter = r.Kept.RekeyedAfter
		if held, err := hostreport.DecodeKeyDoc([]byte(r.Kept.Doc)); err != nil || held.Key != next.Key {
			rec.RekeyedAfter = max(rec.RekeyedAfter, cmp.Or(r.Kept.HeadVersion, r.Head.Version, 1))
		}
	}
	return next, rec, nil
}

// vouchedKeyDoc reads payload and sig as the document only when an admin key of head signed them, and only then compares
// tenant and host, because the unsigned fields are the coordinator's and the host's word. ReadKeyDoc and [KeptKey] both
// call it, so that the 2 can't drift.
func vouchedKeyDoc(ctx context.Context, v sigdoc.Verifier, head policydoc.Doc, dropped []ssh.PublicKey, tenant, host, called string, payload, sig []byte) (hostreport.KeyDoc, error) {
	doc, err := hostreport.VerifyKeyDoc(ctx, v, policydoc.NamespaceKeys(head), payload, sig)
	if err != nil {
		kind := ErrKeyDocUnverified
		if errors.Is(err, sshsig.ErrUntrustedKey) && signedByDropped(ctx, v, dropped, tenant, host, payload, sig) {
			kind = ErrKeyDocUncounted
		}
		return hostreport.KeyDoc{}, &VerifyError{What: called + " does not verify under the head's admin keys", Kind: kind, Err: err}
	}
	if doc.Tenant != tenant || doc.Host != host {
		return hostreport.KeyDoc{}, &VerifyError{What: called + " is not for it", Err: ErrKeyDocScope}
	}
	return doc, nil
}

// signedByDropped verifies the signature, and not only the key that it names, so that the coordinator can force
// [ErrKeyDocUncounted] only with a document that a dropped key did sign for this host.
func signedByDropped(ctx context.Context, v sigdoc.Verifier, dropped []ssh.PublicKey, tenant, host string, payload, sig []byte) bool {
	if len(dropped) == 0 {
		return false
	}
	doc, err := hostreport.VerifyKeyDoc(ctx, v, dropped, payload, sig)
	return err == nil && doc.Tenant == tenant && doc.Host == host
}
