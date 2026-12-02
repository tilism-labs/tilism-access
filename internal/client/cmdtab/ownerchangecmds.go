package cmdtab

import (
	"context"
	"errors"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/approve"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
)

const ownerChangeVersion = 1

// A failure that has no stop of its own, a failed publish included, is the stop [stopOther]. endRevocationHeld is an
// agent_remove whose policy was published, or waits for the other admin keys, while the agent's revocation is held on this
// device ([publish.ErrRecordHeld]), which is exit 3 with its words on stderr.
const (
	endAlready        = "already"
	endDenied         = "denied"
	endRevocationHeld = "revocation-held"
)

// ownerApproveDoc is `publish --json`'s document with the change's id, its end, its stop and, for `still-covered`, the
// Go-quoted target of the grant that still gives the access.
type ownerApproveDoc struct {
	V          int             `json:"v"`
	ID         string          `json:"id"`
	Changes    []publishChange `json:"changes"`
	Policy     *statusPolicy   `json:"policy"`
	PostedTo   []string        `json:"posted_to"`
	Refused    []string        `json:"refused"`
	WaitingFor []string        `json:"waiting_for"`
	End        *string         `json:"end"`
	Stop       *string         `json:"stop"`
	CoveredBy  *string         `json:"covered_by"`
}

type ownerDenyDoc struct {
	V    int     `json:"v"`
	ID   string  `json:"id"`
	End  *string `json:"end"`
	Stop *string `json:"stop"`
}

func isOwnerChangeID(arg string) bool { return strings.HasPrefix(arg, ownerchange.IDPrefix) }

// ownerChangeArgs requires --json, no flag of the agent's request form, and an ID of `o-` and 32 lower-case hex digits.
// It returns the ID.
func (c *Call) ownerChangeArgs(verb string) (string, error) {
	switch {
	case !c.Has("json"):
		return "", errors.New(verb + " o-… is the app's answer to a Console's change and takes --json")
	case c.Has("yes") || c.Has("note"):
		return "", errors.New(verb + " o-… takes no --yes and no --note")
	}
	return ownerchange.ParseID(c.Args[0])
}

// approveOwnerChangeHandler prints the document with `stop` set at exit 1 with its reason on stderr, and is exit 3 at a
// wait or a removal whose revocation is held. A busy lock and a locked read key print nothing, because they promise that
// nothing was done (exit 75 and 77).
func approveOwnerChangeHandler(ctx context.Context, c *Call) error {
	return approveOwnerChangeWith(ctx, c, approve.Approver{Admin: c.adminFor()}.ApproveOwnerChange)
}

func approveOwnerChangeWith(ctx context.Context, c *Call, run func(ctx context.Context, id string) (publish.AppResult, error)) error {
	id, err := c.ownerChangeArgs("approve")
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	res, err := run(ctx, id)
	return writeOwnerChangeEnd(c, newOwnerApproveDoc(id, res, err), err, res.Waiting != "")
}

func newOwnerApproveDoc(id string, res publish.AppResult, err error) ownerApproveDoc {
	pub := newPublishDoc(res)
	doc := ownerApproveDoc{V: ownerChangeVersion, ID: id, Changes: pub.Changes, Policy: pub.Policy, PostedTo: pub.PostedTo,
		Refused: pub.Refused, WaitingFor: pub.WaitingFor}
	var stop *ownerchange.Stop
	switch {
	case errors.Is(err, ownerchange.ErrAlready):
		doc.End = orNull(endAlready)
	case errors.Is(err, publish.ErrRecordHeld):
		doc.End = orNull(endRevocationHeld)
	case errors.As(err, &stop) && stop.CoveredBy != "":
		doc.Stop, doc.CoveredBy = orNull(stop.ID), orNull(policy.Verbatim(stop.CoveredBy))
	case err != nil && !errors.Is(err, publish.ErrRevokedPolicyWaits):
		doc.Stop = orNull(ownerStopOf(err))
	}
	return doc
}

// denyOwnerChangeHandler is `tilism deny o-… --json`, whose exits are those of [approveOwnerChangeHandler] but the wait.
func denyOwnerChangeHandler(ctx context.Context, c *Call) error {
	return denyOwnerChangeWith(ctx, c, approve.Approver{Admin: c.adminFor()}.DenyOwnerChange)
}

func denyOwnerChangeWith(ctx context.Context, c *Call, run func(ctx context.Context, id string) error) error {
	id, err := c.ownerChangeArgs("deny")
	if err != nil {
		return &ExitError{ExitUsage, err}
	}
	err = run(ctx, id)
	doc := ownerDenyDoc{V: ownerChangeVersion, ID: id}
	if err == nil {
		doc.End = orNull(endDenied)
	} else {
		doc.Stop = orNull(ownerStopOf(err))
	}
	return writeOwnerChangeEnd(c, doc, err, false)
}

// writeOwnerChangeEnd prints doc and returns the exit of err: 0, or 3 when waiting, for none and for [ownerchange.ErrAlready],
// 3 with err on stderr for a held revocation and for [publish.ErrRevokedPolicyWaits], and 1 with err on stderr for a stop. A
// busy lock and a locked read key print no document ([publish.LockedOut]).
func writeOwnerChangeEnd(c *Call, doc any, err error, waiting bool) error {
	if publish.LockedOut(err) {
		return err
	}
	if werr := jsondoc.Write(c.Stdout, doc); werr != nil {
		return errors.Join(werr, err)
	}
	switch {
	case errors.Is(err, publish.ErrRecordHeld), errors.Is(err, publish.ErrRevokedPolicyWaits):
		return &ExitError{ExitLook, err}
	case err != nil && !errors.Is(err, ownerchange.ErrAlready):
		return &ExitError{ExitFailed, err}
	case waiting:
		return &ExitError{Code: ExitLook}
	}
	return nil
}

func ownerStopOf(err error) string {
	var stop *ownerchange.Stop
	if errors.As(err, &stop) {
		return stop.ID
	}
	return stopOther
}
