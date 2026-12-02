// Package approve is `tilism approve r-…`: the owner's answer to an agent's request, verified under the agent's key in
// the head that this device follows and signed by an admin key through the gate. It takes nothing from the coordination
// service's word: not the state of a request, not an approval's count.
package approve

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	idPrefix     = "r-"
	changePrefix = "c-"
	// maxPages bounds how many pages of pending requests are read to find one, so that a service that never ends its list
	// costs 10 calls and no more.
	maxPages = 10
	// maxCandidates bounds how many distinct documents that carry the requested ID are verified, because each costs a run
	// of ssh-keygen under every agent's key.
	maxCandidates = 4
)

var (
	ErrNoTerminal = errors.New("approving shows you the certificate and asks you to confirm it, which needs a terminal. Run tilism approve in one, or give --yes to answer that question yourself. --yes never replaces the touch of your key")
	// ErrSigned is a request that this device has signed a certificate for already. A request gets 1 certificate whatever the
	// coordination service lists.
	ErrSigned = errors.New("this device has signed a certificate for that request already, and a request gets only 1")
	// ErrChangeID is a change's ID (c-…), which `tilism approve` does not answer. `tilism deny` hands it to `tilism
	// change cancel`.
	ErrChangeID = errors.New("changes are not built yet")
	ErrNotFound = errors.New("no pending request that an agent of your policy signed has that ID")
	ErrDeclined = errors.New("not confirmed, so nothing was signed")
	// ErrDeniedInHelper is an approval that the owner declined on purpose in the signing helper's prompt, which was sent as a
	// denial. It is no failure of the signer: the request is denied, and nothing was signed.
	ErrDeniedInHelper = errors.New("you declined in your signing helper")

	errNoPolicy = errors.New("this device follows no published policy, so it can't tell which agent signed a request. Run tilism publish first")
)

// Approver is `tilism approve r-…`, with `tilism pending` and `tilism deny r-…`, which share its session and its
// verification of requests. Yes answers only whether to sign, and a nil Verifier means the one that [publish.Publisher]
// makes from the ssh-keygen on the PATH, or in a call into the app from the app's own check.
type Approver struct {
	Admin    keys.Admin
	Verifier sigdoc.Verifier
	Yes      bool
	JSON     bool
}

// session is what a command that speaks to the coordination service as the owner starts from: the service, and the read key's
// tokens, which sign a read and a call with no touch.
type session struct {
	service *svc.Service
	read    coordinator.Signer
	call    coordinator.Signer
}

// open is the session of the owner state s, whose read key file must be the key that s records.
func (a Approver) open(ctx context.Context, paths localstate.Paths, s *keys.State) (session, error) {
	service, err := s.Service()
	if err != nil {
		return session{}, err
	}
	key, err := a.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return session{}, err
	}
	return session{service: service, read: key.Read, call: key.Call}, nil
}

// openPublished is [Approver.open] for a command that reads requests, which it does only under the head of the policy that
// this device follows, so it refuses a device that follows none.
func (a Approver) openPublished(ctx context.Context, paths localstate.Paths, s *keys.State) (session, error) {
	if !s.Published || s.Head == nil {
		return session{}, errNoPolicy
	}
	return a.open(ctx, paths, s)
}

func (a Approver) follow(ctx context.Context, paths localstate.Paths, s *keys.State) (session, policydoc.Parsed, sigdoc.Verifier, error) {
	sess, err := a.openPublished(ctx, paths, s)
	if err != nil {
		return session{}, policydoc.Parsed{}, nil, err
	}
	head, v, err := a.followHead(ctx, paths, s, sess)
	return sess, head, v, err
}

func (a Approver) followHead(ctx context.Context, paths localstate.Paths, s *keys.State, sess session) (policydoc.Parsed, sigdoc.Verifier, error) {
	return a.publisher().FollowHead(ctx, paths, sess.service, s, sess.read)
}

func (a Approver) publisher() publish.Publisher {
	return publish.Publisher{Admin: a.Admin, Verifier: a.Verifier}
}

// ParseID reads a request ID as the owner types it, `r-` and 32 lower-case hex digits, and returns the digits. A change's ID
// (`c-…`) is [ErrChangeID], and any other text is refused as not an ID.
func ParseID(arg string) (string, error) {
	if strings.HasPrefix(arg, changePrefix) {
		return "", fmt.Errorf("%q is a change's ID: %w", arg, ErrChangeID)
	}
	id, ok := strings.CutPrefix(arg, idPrefix)
	if !ok || !names.ValidHex16(id) {
		return "", fmt.Errorf("a request ID is r- and 32 lower-case hex digits, and %q is not one", arg)
	}
	return id, nil
}

// FormatID is the ID of the request whose 32 hex digits are id, as the owner types it. It is the inverse of [ParseID].
func FormatID(id string) string { return idPrefix + id }

// Approve signs and sends the certificate for request id under the owner lock. Every refusal comes before the admin key is
// asked for anything, and a request whose signed certificate was never sent is sent again and signed no second time. The
// signer is asked only for a request with no signed line, so a helper's `denied by the owner` never denies a request that this
// device approved.
func (a Approver) Approve(ctx context.Context, id string) error {
	if !a.Admin.Terminal && !a.Yes {
		return ErrNoTerminal
	}
	return a.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		sess, head, v, err := a.follow(ctx, paths, s)
		if err != nil {
			return err
		}
		service, read, readCall := sess.service, sess.read, sess.call
		req, err := findRequest(ctx, service, s.Tenant, read, v, head.Doc(), id)
		if err != nil {
			return err
		}
		if err := agentdoc.CheckStoredWindow(req.TS, a.Admin.Now()); err != nil {
			return fmt.Errorf("request %s%s has expired or is from the future, so nothing was signed: %w", idPrefix, req.ID, err)
		}
		j, err := approvaljournal.Open(filepath.Join(paths.Owner, localstate.ApprovalJournalFile), a.Admin.Now())
		if err != nil {
			return err
		}
		defer func() { _ = j.Close() }()
		upload := a.uploader(service, s.Tenant, readCall)
		if j.Signed(req.ID) {
			return a.resend(ctx, j, head.Doc(), s.Tenant, req, upload)
		}
		g, err := a.Admin.SigningGate(ctx, *s)
		if err != nil {
			return err
		}
		cert, err := a.sign(g, head.Doc(), s.Tenant, req)
		if errors.Is(err, signer.ErrOwnerDenied) {
			return a.denyForOwner(ctx, sess, s.Tenant, req.ID)
		}
		if err != nil {
			return err
		}
		if err := j.Sign(req, cert.Marshal()); err != nil {
			return err
		}
		return a.post(ctx, j, req, cert.Serial, upload)
	})
}

// findRequest is request id, verified under the key of an agent of d, asked for with GetRequest, which no flood of newer
// requests can hide it from. A document that no agent signed shows no field and is [ErrNotFound].
func findRequest(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, v sigdoc.Verifier, d policydoc.Doc, id string) (agentdoc.Request, error) {
	got, ok, err := coordinator.GetRequest(ctx, service, tenant, read, id)
	switch {
	case coordinator.Unimplemented(err):
		return findListed(ctx, service, tenant, read, v, d, id)
	case err != nil:
		return agentdoc.Request{}, fmt.Errorf("the request could not be read: %w", err)
	case !ok:
		return agentdoc.Request{}, ErrNotFound
	}
	return verifyAs(ctx, v, d, tenant, id, got.GetRequest().GetPayload(), got.GetRequest().GetSig())
}

// findListed is [findRequest] for a service that lists its requests and cannot give 1, and only what [verifyAs] returns is
// used. A second document of the page that verifies under the ID refuses the page ([repeatedID]), because which of the 2 is
// signed would be the service's choice.
func findListed(ctx context.Context, service *svc.Service, tenant string, read coordinator.Signer, v sigdoc.Verifier, d policydoc.Doc, id string) (agentdoc.Request, error) {
	verified := map[[2]string]bool{}
	var after *string
	for range maxPages {
		resp, err := coordinator.ListRequests(ctx, service, tenant, read, after)
		if err != nil {
			return agentdoc.Request{}, fmt.Errorf("the pending requests could not be read: %w", err)
		}
		var found *agentdoc.Request
		for _, listed := range resp.AccessRequests() {
			payload, sig := listed.GetRequest().GetPayload(), listed.GetRequest().GetSig()
			if r, err := agentdoc.DecodeRequest(payload); err != nil || r.ID != id {
				continue
			}
			pair := [2]string{string(payload), string(sig)}
			signed, tried := verified[pair]
			if !tried {
				if len(verified) == maxCandidates {
					return agentdoc.Request{}, fmt.Errorf("the coordination service lists more than %d documents with that ID, which no agent makes", maxCandidates)
				}
				req, err := verifyAs(ctx, v, d, tenant, id, payload, sig)
				if err != nil && !errors.Is(err, ErrNotFound) {
					return agentdoc.Request{}, err
				}
				signed = err == nil
				verified[pair] = signed
				if signed && found == nil {
					found = &req
					continue
				}
			}
			if signed {
				return agentdoc.Request{}, repeatedID(id)
			}
		}
		if found != nil {
			return *found, nil
		}
		if resp.GetNext() == "" {
			break
		}
		next := resp.GetNext()
		after = &next
	}
	return agentdoc.Request{}, ErrNotFound
}

// verifyAs is the request that an agent of d signed in payload and sig for tenant when it is request id, and [ErrNotFound]
// when no agent signed it or it is another request's. Only a verifier that did not run is another error, because that is the
// owner's to fix.
func verifyAs(ctx context.Context, v sigdoc.Verifier, d policydoc.Doc, tenant, id string, payload, sig []byte) (agentdoc.Request, error) {
	req, err := agentdoc.VerifyByAnyAgent(ctx, v, d, tenant, payload, sig)
	switch {
	case errors.Is(err, agentdoc.ErrNoAgent), err == nil && req.ID != id:
		return agentdoc.Request{}, ErrNotFound
	case err != nil:
		return agentdoc.Request{}, fmt.Errorf("a request could not be verified: %w", err)
	}
	return req, nil
}

// sign builds and shows the certificate for the verified request, asks whatever key signs, because a plain `sign` makes no
// promise that a helper shows it, and has g sign exactly the bytes that it shows. It returns the certificate only when
// [approval.CheckOwnerCert] accepts it as signed, so that a signature that no one would accept is never journaled or sent.
func (a Approver) sign(g *gate.Gate, d policydoc.Doc, tenant string, req agentdoc.Request) (*ssh.Certificate, error) {
	cert, err := approval.BuildOwner(d, tenant, g.PublicKey(), req, a.Admin.Now())
	if err != nil {
		return nil, fmt.Errorf("no certificate can be made for request %s%s, so nothing was signed: %w", idPrefix, req.ID, err)
	}
	if err := a.show(d, req, cert); err != nil {
		return nil, err
	}
	if !a.Yes {
		switch yes, err := a.Admin.Confirm(bufio.NewReader(a.Admin.In), "Sign this certificate?"); {
		case err != nil:
			return nil, err
		case !yes:
			return nil, ErrDeclined
		}
	}
	say(a.Admin.Err, "Touch your key to sign the certificate.\n")
	if err := g.SignCert(cert); err != nil {
		return nil, fmt.Errorf("signing the certificate: %w", err)
	}
	if err := approval.CheckOwnerCert(d, tenant, req, cert, a.Admin.Now()); err != nil {
		return nil, fmt.Errorf("the certificate that was signed is not one that your policy allows, so it was not kept or sent: %w", err)
	}
	return cert, nil
}

// denyForOwner answers a helper whose owner declined the certificate's prompt on purpose: it denies request id with no note
// and no second question, and returns [ErrDeniedInHelper] when the service holds the denial. A denial that could not be sent
// leaves the request pending, and the error says so.
func (a Approver) denyForOwner(ctx context.Context, sess session, tenant, id string) error {
	if err := sendDenial(ctx, sess, tenant, &ownerv1.DenyRequestRequest{Id: id}); err != nil {
		return fmt.Errorf("you declined in your signing helper, and nothing was signed. %w", err)
	}
	return fmt.Errorf("%w: request %s%s is denied, and nothing was signed", ErrDeniedInHelper, idPrefix, id)
}

func (a Approver) post(ctx context.Context, j *approvaljournal.Journal, req agentdoc.Request, serial uint64, upload approvaljournal.Upload) error {
	if err := j.Post(ctx, req.ID, upload); err != nil {
		return err
	}
	say(a.Admin.Out, "Approved request %s%s with certificate %d. The agent can fetch it now.\n", idPrefix, req.ID, serial)
	return nil
}

// resend answers a request that has a signed line: its certificate goes out again with no new signature when it was signed for
// this request and this policy still allows it. Anything else is [ErrSigned], because a request gets 1 certificate.
func (a Approver) resend(ctx context.Context, j *approvaljournal.Journal, d policydoc.Doc, tenant string, req agentdoc.Request, upload approvaljournal.Upload) error {
	for _, c := range j.Pending(a.Admin.Now()) {
		if c.ID != req.ID {
			continue
		}
		switch err := c.Matches(req); {
		case errors.Is(err, approvaljournal.ErrOtherRequest):
			return fmt.Errorf("%w. The service now lists another document under that ID than the one that was signed, so the certificate was not sent again", ErrSigned)
		case err != nil:
			return err
		}
		cert, err := approvaljournal.ParseCert(c.Cert)
		if err != nil {
			return fmt.Errorf("the journaled certificate was not sent again: %w", err)
		}
		if err := approval.CheckOwnerCert(d, tenant, req, cert, a.Admin.Now()); err != nil {
			return fmt.Errorf("%w. The certificate that was signed for it is not one that your policy allows now, so it was not sent again: %w", ErrSigned, err)
		}
		return a.post(ctx, j, req, cert.Serial, upload)
	}
	return fmt.Errorf("%w. The agent has to ask again", ErrSigned)
}

// uploader sends a certificate with ApproveRequest under a call token of the read key, which needs no touch, because the
// certificate that an admin key signed is what counts. An answer that the service will not change wraps
// [approvaljournal.ErrFinal], and every other failure leaves the certificate journaled for [Approver.resend].
func (a Approver) uploader(service *svc.Service, tenant string, sign coordinator.Signer) approvaljournal.Upload {
	return func(ctx context.Context, id string, cert []byte) error {
		resp, err := coordinator.ApproveRequest(ctx, service, tenant, sign, id, cert)
		switch {
		case coordinator.Unauthenticated(err):
			return coordinator.RefusedToken("the certificate's upload", fmt.Sprintf("The signed certificate is kept, and tilism approve %s%s sends it again with a new token", idPrefix, id), err)
		case err != nil:
			return fmt.Errorf("the certificate could not be sent. It is kept, and tilism approve %s%s sends it again: %w", idPrefix, id, err)
		}
		return answer(resp)
	}
}

// answer is nil for a certificate that the service holds, and otherwise an error that wraps [approvaljournal.ErrFinal] and
// says why. A refusal for the scope, the key or the form means the service and this device disagree about the same check.
func answer(resp *ownerv1.ApproveRequestResponse) error {
	if held(resp.GetVerdict()) {
		return nil
	}
	if text, ok := lostTo(resp.GetRefusal()); ok {
		return fmt.Errorf("%w: %s", approvaljournal.ErrFinal, text)
	}
	return fmt.Errorf("%w: the coordination service refused a certificate that this device's own check accepted (%s), which means they disagree and needs a look", approvaljournal.ErrFinal, resp.GetRefusal())
}

// held is whether the service holds the document that an upload or a denial carried, which it does for a document that it
// stored and for the same one again.
func held(v ownerv1.UploadVerdict) bool {
	return v == ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED || v == ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE
}

// lostTo is the owner's words for a refusal that says the request is decided or gone, and false for any other refusal.
func lostTo(r ownerv1.Refusal) (string, bool) {
	if r == ownerv1.Refusal_REFUSAL_STALE {
		return "another approval or a denial decided the request first", true
	}
	if r == ownerv1.Refusal_REFUSAL_WINDOW {
		return "the request expired", true
	}
	return "", false
}

func say(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
