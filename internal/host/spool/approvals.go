//go:build unix

package spool

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// ApprovalsName is outbox/approvals.json: every certificate that the host signed for an agent's request and that the
// coordinator may not hold yet. Apply writes it, and sync posts each entry.
const ApprovalsName = "approvals.json"

const (
	// MaxApprovals is the most entries of approvals.json. It is the signer's journal cap, so that every journaled
	// certificate fits the outbox.
	MaxApprovals = 256
	// MaxCert is the longest certificate of an entry in bytes, the same as proto's Approve.cert and the signer's
	// journal's bound, so that every journaled certificate fits the outbox. It is a copy because pkg/proto stays out of
	// apply.
	MaxCert = 4096
	// ApprovalsCap is the most bytes of approvals.json: the frame, and per entry its frame, its id of 32 digits and its
	// certificate of MaxCert bytes as base64. It counts a comma after the last entry, which the file never has.
	ApprovalsCap = len(`{"approvals":[],"v":1}`) + MaxApprovals*(len(`{"cert":"","id":""},`)+(MaxCert+2)/3*4+approvalIDLen)

	approvalsMode = 0o640
	approvalIDLen = 32
)

type Approval struct {
	Cert []byte
	ID   string
}

// Approvals is the content of outbox/approvals.json: the entries in ascending order of ID, with no ID twice.
type Approvals struct {
	Entries []Approval
}

// wireApprovals is approvals.json as canon reads it. canon has no byte type, so a certificate is its base64 here.
type wireApprovals struct {
	Approvals []wireApproval `bundle:"approvals,max=256"`
	V         uint64         `bundle:"v"`
}

type wireApproval struct {
	Cert string `bundle:"cert"`
	ID   string `bundle:"id"`
}

// approvalsLimits hold every legal file: a certificate of MaxCert bytes is 5,464 characters of base64, and MaxHeld is
// twice the cap.
var approvalsLimits = canon.Limits{
	MaxBytes: ApprovalsCap, MaxDepth: 3, MaxKey: 16, MaxString: (MaxCert + 2) / 3 * 4, MaxEntries: MaxApprovals,
	MaxValues: 3 + 3*MaxApprovals, MaxHeld: 2 * ApprovalsCap,
}

// validate holds an approvals.json to what apply writes. canon has already held the entry count to MaxApprovals.
func (w wireApprovals) validate() error {
	if w.V != 1 {
		return errors.New("v is not 1")
	}
	for i, a := range w.Approvals {
		switch {
		case len(a.ID) != approvalIDLen || strings.Trim(a.ID, "0123456789abcdef") != "":
			return fmt.Errorf("entry %d: id is not %d lower-case hex digits", i, approvalIDLen)
		case i > 0 && a.ID <= w.Approvals[i-1].ID:
			return fmt.Errorf("entry %d: id is not above the one before it", i)
		}
	}
	return nil
}

// EncodeApprovals returns the bytes of approvals.json for a, and an error for an a that [DecodeApprovals] would refuse,
// so that apply cannot write a file that sync then refuses.
func EncodeApprovals(a Approvals) ([]byte, error) {
	w := wireApprovals{V: 1}
	for _, e := range a.Entries {
		w.Approvals = append(w.Approvals, wireApproval{Cert: base64.StdEncoding.EncodeToString(e.Cert), ID: e.ID})
	}
	b, err := canon.Encode(&w)
	if err != nil {
		return nil, fmt.Errorf("spool: %s: %w", ApprovalsName, err)
	}
	if _, err := DecodeApprovals(b); err != nil {
		return nil, err
	}
	return b, nil
}

// DecodeApprovals is the 1 reader of approvals.json, and it refuses anything but the canonical form of at most
// [ApprovalsCap] bytes, including more than MaxApprovals entries and a certificate over MaxCert bytes.
func DecodeApprovals(b []byte) (Approvals, error) {
	w, err := canon.DecodeChecked(b, approvalsLimits, wireApprovals.validate)
	if err != nil {
		return Approvals{}, fmt.Errorf("spool: %s: %w", ApprovalsName, err)
	}
	var a Approvals
	for i, e := range w.Approvals {
		cert, err := wire.Unbase64(e.Cert)
		if err == nil && (len(cert) == 0 || len(cert) > MaxCert) {
			err = fmt.Errorf("a certificate of %d bytes, not 1 to %d", len(cert), MaxCert)
		}
		if err != nil {
			return Approvals{}, fmt.Errorf("spool: %s: entry %d: %w", ApprovalsName, i, err)
		}
		a.Entries = append(a.Entries, Approval{Cert: cert, ID: e.ID})
	}
	return a, nil
}

// WriteApprovals replaces outbox/approvals.json with a, whole or not at all. It refuses an a that [EncodeApprovals]
// refuses and then writes nothing.
func (s *Spool) WriteApprovals(a Approvals) error {
	b, err := EncodeApprovals(a)
	if err != nil {
		return err
	}
	return writeAtomic(s.outbox, ApprovalsName, b, approvalsMode, s.l.RootUID, s.l.SyncGID)
}

// Approvals reads outbox/approvals.json. A host that has none gives an error that Is os.ErrNotExist.
func (s *Spool) Approvals() (Approvals, error) { return readApprovals(s.outbox, s.l.RootUID) }

// Approvals reads outbox/approvals.json under the outbox's open rules: a regular file of root with 1 link, at most
// [ApprovalsCap] bytes, in the form that [DecodeApprovals] takes. A missing file is an error that Is os.ErrNotExist.
func (s *SyncSide) Approvals() (Approvals, error) { return readApprovals(s.outbox, s.l.RootUID) }

func readApprovals(outbox, owner int) (Approvals, error) {
	b, err := readRegular(outbox, ApprovalsName, owner, int64(ApprovalsCap))
	if err != nil {
		return Approvals{}, fmt.Errorf("spool: outbox %s: %w", ApprovalsName, err)
	}
	return DecodeApprovals(b)
}
