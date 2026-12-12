package cmdtab

import (
	"context"
	"errors"

	"github.com/tilism-labs/tlmaccess/internal/client/jsondoc"
	"github.com/tilism-labs/tlmaccess/internal/client/publish"
)

const devicePendingVersion = 1

// devicePendingDoc is the document that `device pending --json` prints. Every key is always present and every list is []
// when empty.
type devicePendingDoc struct {
	V        int                 `json:"v"`
	ReadAt   string              `json:"read_at"`
	Invites  []pendingInviteDoc  `json:"invites"`
	Requests []pendingRequestDoc `json:"requests"`
	Kept     []pendingKeptDoc    `json:"kept"`
	Refused  []pendingRefusedDoc `json:"refused"`
}

type pendingKeptDoc struct {
	RequestID string `json:"request_id"`
	Label     string `json:"label"`
	TS        string `json:"ts"`
	Until     string `json:"until"`
}

type pendingInviteDoc struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Expires   string `json:"expires"`
	InvitedBy string `json:"invited_by"`
	InvitedAt string `json:"invited_at"`
}

type pendingRequestDoc struct {
	RequestID string             `json:"request_id"`
	Label     string             `json:"label"`
	Kind      string             `json:"kind"`
	TS        string             `json:"ts"`
	Version   uint64             `json:"version"`
	Head      string             `json:"head"`
	OwnHead   bool               `json:"own_head"`
	Identity  pendingIdentityDoc `json:"identity"`
}

// pendingIdentityDoc is the `identity` of a request: the coordination service's word on the sign-in that made it, whose keys
// that its method does not have are null.
type pendingIdentityDoc struct {
	MethodID     string  `json:"method_id"`
	Method       string  `json:"method"`
	Email        *string `json:"email"`
	Login        *string `json:"login"`
	PasskeyLabel *string `json:"passkey_label"`
}

type pendingRefusedDoc struct {
	Of  string `json:"of"`
	N   int    `json:"n"`
	Why string `json:"why"`
}

func newDevicePendingDoc(p publish.Pending) devicePendingDoc {
	doc := devicePendingDoc{
		V: devicePendingVersion, ReadAt: jsondoc.Time(p.ReadAt),
		Invites: []pendingInviteDoc{}, Requests: []pendingRequestDoc{}, Kept: []pendingKeptDoc{}, Refused: []pendingRefusedDoc{},
	}
	for _, i := range p.Invites {
		doc.Invites = append(doc.Invites, pendingInviteDoc{
			ID: i.ID, Label: i.Label, Expires: jsondoc.Time(i.Expires), InvitedBy: i.InvitedBy, InvitedAt: jsondoc.Time(i.InvitedAt),
		})
	}
	for _, r := range p.Requests {
		doc.Requests = append(doc.Requests, newPendingRequestDoc(r))
	}
	for _, k := range p.Kept {
		doc.Kept = append(doc.Kept, pendingKeptDoc{RequestID: k.RequestID, Label: k.Label, TS: jsondoc.Time(k.TS), Until: jsondoc.Time(k.Until)})
	}
	for _, r := range p.Refused {
		doc.Refused = append(doc.Refused, pendingRefusedDoc{Of: r.Of, N: r.N, Why: r.Why})
	}
	return doc
}

func newPendingRequestDoc(r publish.PendingRequest) pendingRequestDoc {
	return pendingRequestDoc{
		RequestID: r.RequestID, Label: r.Label, Kind: r.Kind, TS: jsondoc.Time(r.TS), Version: r.Version, Head: r.Head,
		OwnHead: r.OwnHead, Identity: newPendingIdentityDoc(r.Identity),
	}
}

func newPendingIdentityDoc(id publish.PendingIdentity) pendingIdentityDoc {
	return pendingIdentityDoc{MethodID: id.MethodID, Method: id.Method, Email: id.Email, Login: id.Login, PasskeyLabel: id.PasskeyLabel}
}

// devicePendingHandler is `tlmaccess device pending --json`, which has no terminal form. It prints the document in 1 write
// after the read, so that an error leaves stdout empty.
func devicePendingHandler(ctx context.Context, c *Call) error {
	return devicePendingWith(ctx, c, publish.Publisher{Admin: c.adminFor(), Life: publish.DefaultLife}.DevicePending)
}

func devicePendingWith(ctx context.Context, c *Call, read func(context.Context) (publish.Pending, error)) error {
	switch {
	case len(c.Args) > 0:
		return &ExitError{ExitUsage, errors.New("device pending takes no arguments. Run tlmaccess help device pending for its form")}
	case !c.Has("json"):
		return &ExitError{ExitUsage, errors.New("device pending is the app's read of what waits for approval, so it takes --json. Run tlmaccess help device pending for its form")}
	}
	pending, err := read(ctx)
	if err != nil {
		return err
	}
	return jsondoc.Write(c.Stdout, newDevicePendingDoc(pending))
}
