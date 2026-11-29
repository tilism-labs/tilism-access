package cmdtab

import (
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const deviceVersion = 1

// deviceDoc is the document that `device add --json` prints. Every key is always present, so a key with no value is a nil
// pointer, which is null.
type deviceDoc struct {
	V          int             `json:"v"`
	Label      string          `json:"label"`
	Invite     deviceInviteDoc `json:"invite"`
	Approver   *string         `json:"approver"`
	CodeResult *string         `json:"code_result"`
	TriesLeft  *int            `json:"tries_left"`
	WaitingFor []string        `json:"waiting_for"`
	Retry      *string         `json:"retry"`
	End        *string         `json:"end"`
}

// deviceInviteDoc is the `invite` of a document. It holds no word of the device token but the invite's ID, its tenant and its
// version.
type deviceInviteDoc struct {
	ID          string `json:"id"`
	Expires     string `json:"expires"`
	Tenant      string `json:"tenant"`
	Version     uint64 `json:"version"`
	AnchorCheck string `json:"anchor_check"`
}

func newDeviceDoc(r publish.DeviceResult) deviceDoc {
	doc := deviceDoc{
		V: deviceVersion, Label: r.Label, WaitingFor: []string{},
		Invite: deviceInviteDoc{ID: r.Invite.ID, Expires: jsondoc.Time(r.Invite.Expires), Tenant: r.Invite.Tenant, Version: r.Invite.Version, AnchorCheck: r.Invite.AnchorCheck},
	}
	if r.Waiting != "" {
		doc.WaitingFor = []string{r.Waiting}
	}
	if r.End != "" {
		doc.End = &r.End
	}
	return doc
}
