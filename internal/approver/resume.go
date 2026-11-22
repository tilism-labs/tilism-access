package approver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
)

// Requests gives the verified request, from the pass's listing, that the journaled certificate for id was signed for, or an
// error, which leaves the certificate pending. The journal keeps only the request's digest, because a request holds the
// agent's reason and CI token.
type Requests func(id string) (agentdoc.Request, error)

// Resume uploads the journaled bytes of a signed, unposted certificate only when the listed request has the signed line's digest and
// [approval.CheckDelegateCert] accepts it on the pass's head; it never signs. A refused certificate stays pending and its ID is never
// signed again. A joined [approvaljournal.ErrJournal] is the caller's to exit on, and an [approvaljournal.ErrFinal] answer posts the line
// and is no error.
func (s *State) Resume(ctx context.Context, p Pass, tenant string, now time.Time, request Requests, upload approvaljournal.Upload) error {
	var errs []error
	for _, c := range s.Journal.Pending(now) {
		if err := s.resume(ctx, p, tenant, now, c, request, upload); err != nil {
			errs = append(errs, fmt.Errorf("approver: request %s: %w", c.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *State) resume(ctx context.Context, p Pass, tenant string, now time.Time, c approvaljournal.Signed, request Requests, upload approvaljournal.Upload) error {
	req, err := request(c.ID)
	if err != nil {
		return err
	}
	if err := c.Matches(req); err != nil {
		return fmt.Errorf("the listing gave another request than the signed one: %w", err)
	}
	cert, err := approvaljournal.ParseCert(c.Cert)
	if err != nil {
		return fmt.Errorf("not uploaded: %w", err)
	}
	if err := approval.CheckDelegateCert(p.Head.Doc(), tenant, p.Delegation, req, cert, now); err != nil {
		return fmt.Errorf("not uploaded: %w", err)
	}
	if err := s.Journal.Post(ctx, c.ID, upload); !errors.Is(err, approvaljournal.ErrFinal) {
		return err
	}
	return nil
}
