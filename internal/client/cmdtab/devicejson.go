package cmdtab

import (
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const deviceVersion = 1

// deviceDoc is the document that `device add --json` prints. Every key is always present, so a key that the result gives no
// value is a nil pointer, which is null.
type deviceDoc struct {
	V             int             `json:"v"`
	Label         string          `json:"label"`
	Invite        deviceInviteDoc `json:"invite"`
	Approver      *string         `json:"approver"`
	CodeResult    *string         `json:"code_result"`
	TriesLeft     *int            `json:"tries_left"`
	WaitingFor    []string        `json:"waiting_for"`
	Retry         *string         `json:"retry"`
	End           *string         `json:"end"`
	Ways          []string        `json:"ways"`
	Code          *string         `json:"code"`
	Payload       *string         `json:"payload"`
	ProofResult   *string         `json:"proof_result"`
	PayloadReason *string         `json:"payload_reason"`
}

// deviceInviteDoc is the `invite` of a document. It holds no word of the device token but the invite's ID, its tenant and its
// version, and its anchor_check is null in `device approve`, whose device does not know the token's head.
type deviceInviteDoc struct {
	ID          string  `json:"id"`
	Expires     string  `json:"expires"`
	Tenant      string  `json:"tenant"`
	Version     uint64  `json:"version"`
	AnchorCheck *string `json:"anchor_check"`
	InvitedBy   *string `json:"invited_by,omitempty"`
	InvitedAt   *string `json:"invited_at,omitempty"`
}

// newDeviceDoc sets tries_left only while the run waits for a code and at the end of the 3rd code that differed, so it is
// read from r's words and not from the zero of r.TriesLeft.
func newDeviceDoc(r publish.DeviceResult) deviceDoc {
	doc := deviceDoc{
		V: deviceVersion, Label: r.Label, WaitingFor: []string{},
		Invite:   deviceInviteDoc{ID: r.Invite.ID, Expires: jsondoc.Time(r.Invite.Expires), Tenant: r.Invite.Tenant, Version: r.Invite.Version, AnchorCheck: orNull(r.Invite.AnchorCheck)},
		Approver: orNull(r.Approver), CodeResult: orNull(r.CodeResult), Retry: orNull(r.Retry), End: orNull(r.End),
		Ways: []string{}, Code: orNull(r.Code), Payload: orNull(r.Payload), ProofResult: orNull(r.ProofResult), PayloadReason: orNull(r.PayloadReason),
	}
	if ways := r.Ways(); ways != nil {
		doc.Ways = ways
	}
	if by := r.Invite.InvitedBy; by != nil {
		at := jsondoc.Time(by.At)
		doc.Invite.InvitedBy, doc.Invite.InvitedAt = &by.Device, &at
	}
	if r.Waiting != "" {
		doc.WaitingFor = []string{r.Waiting}
	}
	if r.Waiting == publish.DeviceWaitCode || r.End == publish.DeviceEndMismatch {
		doc.TriesLeft = &r.TriesLeft
	}
	return doc
}

func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// deviceExit is the exit of a run that printed r's document: 0 for [publish.DeviceEndJoined], the only document of a join
// that is done, and 3 for every other. At either exit r.Refusal is the 1 line on stderr.
func deviceExit(r publish.DeviceResult) error {
	switch {
	case r.End != publish.DeviceEndJoined:
		return &ExitError{Code: ExitLook, Err: r.Refusal}
	case r.Refusal != nil:
		return &ExitError{Code: ExitDone, Err: r.Refusal}
	}
	return nil
}
