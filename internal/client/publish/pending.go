package publish

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

const (
	ofInvite   = "invite"
	ofRequest  = "request"
	whyTenant  = "tenant"
	whyInvalid = "invalid"
)

var errOtherHead = errors.New("this device sees another policy than the one that the join request names")

// PendingInvite is an open or joined device invite, as this device verified it.
type PendingInvite struct {
	ID        string
	Label     string
	Expires   time.Time
	InvitedBy string
	InvitedAt time.Time
}

// PendingRequest is a live join request whose signature and tenant verified. Kind is the new device's own report, Identity is the
// coordination service's word on the sign-in, and OwnHead is whether Version and Head are this device's head.
type PendingRequest struct {
	RequestID string
	Label     string
	Kind      string
	TS        time.Time
	Version   uint64
	Head      string
	OwnHead   bool
	Identity  PendingIdentity

	// held is whether that head already holds the request's device ([requestDeviceHeld]); only the terminal's choice
	// between the question and the code uses it.
	held bool
}

// PendingKept is a join request whose device this device published and whose confirmation code it can show again. Until is ts
// plus [join.ConfirmLife], and it holds nothing that the code is computed from.
type PendingKept struct {
	RequestID string
	Label     string
	TS        time.Time
	Until     time.Time
}

// PendingIdentity is the sign-in identity that made a join request, which no signature backs.
type PendingIdentity struct {
	MethodID     string
	Method       string
	Email        *string
	Login        *string
	PasskeyLabel *string
}

// pendingIdentity is the identity of a listed request. A request with none is an error and never an anonymous request, because
// the approver shows who made it.
func pendingIdentity(stored *ownerv1.StoredJoinRequest) (PendingIdentity, error) {
	if stored.GetIdentity() == nil {
		return PendingIdentity{}, errors.New("the coordination service lists a join request with no sign-in identity, so nothing was listed")
	}
	return pendingIdentityOf(stored.GetIdentity()), nil
}

func pendingIdentityOf(id *ownerv1.JoinIdentity) PendingIdentity {
	if id == nil {
		return PendingIdentity{}
	}
	return PendingIdentity{MethodID: id.GetMethodId(), Method: id.GetMethod(), Email: id.Email, Login: id.Login, PasskeyLabel: id.PasskeyLabel}
}

// PendingRefused is a listed invite or join request that this device did not offer, which holds nothing that an app could
// act on. Why is [whyTenant] or [whyInvalid], so that no text of the refused document reaches the app.
type PendingRefused struct {
	Of  string
	N   int
	Why string
}

// Pending is what `tilism device pending --json` says: what waits for an owner device to approve, newest first.
type Pending struct {
	ReadAt   time.Time
	Invites  []PendingInvite
	Requests []PendingRequest
	Kept     []PendingKept
	Refused  []PendingRefused
}

// DevicePending lists the open or joined device invites, the live join requests of the tenant, and the join requests that this
// device kept ([PendingKept]), and signs nothing. A listing that can't be read, or a signature check that did not run to a
// verdict, is an error and never an empty list.
func (p Publisher) DevicePending(ctx context.Context) (Pending, error) {
	p.Admin.Out, p.Admin.Terminal = io.Discard, false
	a := &Approval{p: p, rules: deviceRules}
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) })
	if err != nil {
		return Pending{}, err
	}
	out := Pending{ReadAt: p.Admin.Now()}
	if err := a.listInvites(ctx, &out); err != nil {
		return Pending{}, err
	}
	if err := a.listRequests(ctx, &out); err != nil {
		return Pending{}, err
	}
	if err := a.listKept(ctx, &out); err != nil {
		return Pending{}, err
	}
	return out, nil
}

func (a *Approval) listKept(ctx context.Context, out *Pending) error {
	kept, err := a.heldKeptRequests(ctx)
	if err != nil {
		return err
	}
	for _, k := range kept {
		req := k.req.Decoded()
		ts := time.Unix(int64(req.TS), 0) //nolint:gosec // G115: DecodeJoinRequest's grammar bounds ts
		out.Kept = append(out.Kept, PendingKept{RequestID: req.RequestID, Label: req.Label, TS: ts, Until: ts.Add(join.ConfirmLife)})
	}
	slices.SortFunc(out.Kept, func(x, y PendingKept) int {
		return cmp.Or(y.TS.Compare(x.TS), strings.Compare(x.RequestID, y.RequestID))
	})
	return nil
}

// listInvites adds to out the device invites of the listing, each verified by [Approval.verifyDeviceInvite] under the head that a
// follows. An agent's invite is skipped, and an invite that does not verify is refused.
func (a *Approval) listInvites(ctx context.Context, out *Pending) error {
	rows, err := a.sess.allRows(ctx)
	if err != nil {
		return err
	}
	for i, row := range rows {
		if !openRow(row) {
			continue
		}
		stored, err := coordinator.OwnerGetInvite(ctx, a.sess.service, a.sess.tenant, a.sess.read, row.GetInviteId())
		if err != nil {
			return fmt.Errorf("an invite could not be read, so nothing was listed: %w", err)
		}
		if isAgentInvite(stored) {
			continue
		}
		named := *a
		named.name = row.GetAgent()
		verified, by, err := named.verifyDeviceInvite(ctx, stored, join.Want{InviteID: row.GetInviteId()})
		if err != nil {
			if didNotRun(ctx, err) {
				return fmt.Errorf("an invite could not be checked, so nothing was listed: %w", err)
			}
			// An invite that does not verify, another tenant's included, is invalid, because tenant is given to a
			// request alone.
			out.Refused = append(out.Refused, PendingRefused{Of: ofInvite, N: i + 1, Why: whyInvalid})
			continue
		}
		inv, _ := verified.DeviceInvite()
		out.Invites = append(out.Invites, PendingInvite{
			ID: inv.InviteID, Label: inv.Label, Expires: time.Unix(int64(inv.Expires), 0), InvitedBy: by, InvitedAt: time.Unix(int64(inv.TS), 0), //nolint:gosec // G115: DecodeDeviceInvite holds both times to 2^53-1
		})
	}
	return nil
}

// listRequests adds to out the join requests that the service lists, each verified by [agentdoc.VerifyJoinRequest] for this
// device's tenant. A request that does not verify is refused, and so has no request_id that an app could act on.
func (a *Approval) listRequests(ctx context.Context, out *Pending) error {
	resp, err := coordinator.ListJoinRequests(ctx, a.sess.service, a.sess.tenant, a.sess.read)
	switch {
	case coordinator.Unauthenticated(err):
		return coordinator.RefusedReadToken("the read of the join requests", "Nothing was signed", err)
	case err != nil:
		return fmt.Errorf("the join requests could not be listed: %w", err)
	}
	for i, stored := range resp.GetRequests() {
		signed := stored.GetRequest()
		req, err := agentdoc.VerifyJoinRequest(ctx, a.v, signed.GetPayload(), signed.GetSig(), a.sess.tenant)
		switch {
		case didNotRun(ctx, err):
			return fmt.Errorf("a join request could not be checked, so nothing was listed: %w", err)
		case err != nil:
			out.Refused = append(out.Refused, PendingRefused{Of: ofRequest, N: i + 1, Why: refusalWhy(err)})
			continue
		}
		identity, err := pendingIdentity(stored)
		if err != nil {
			return err
		}
		out.Requests = append(out.Requests, pendingRequestOf(req, a.head, identity))
	}
	return nil
}

func pendingRequestOf(req agentdoc.JoinRequest, head policydoc.Parsed, identity PendingIdentity) PendingRequest {
	return PendingRequest{
		RequestID: req.RequestID, Label: req.Label, Kind: req.Kind, TS: time.Unix(int64(req.TS), 0), //nolint:gosec // G115: DecodeJoinRequest's grammar bounds ts
		Version: req.Version, Head: req.Head, OwnHead: checkRequestHead(head, req) == nil, Identity: identity,
		held: requestDeviceHeld(head, req),
	}
}

// checkRequestHead requires the request's version and head to both be those of the head that this device follows, and returns
// [errOtherHead] otherwise. The version alone is not enough, because a coordinator that serves 2 sides different heads under
// 1 version is a fork.
func checkRequestHead(head policydoc.Parsed, req agentdoc.JoinRequest) error {
	if req.Version != head.Doc().Version || req.Head != head.Hash() {
		return errOtherHead
	}
	return nil
}

func refusalWhy(err error) string {
	if errors.Is(err, bundle.ErrScope) {
		return whyTenant
	}
	return whyInvalid
}
