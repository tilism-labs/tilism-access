package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// The words of `scan_result`, what a run found of the role swap's scan. A refused payload and a code that differs are spelt as
// `device add`'s `code_result` spells them.
const (
	scanPayloadRefused = DeviceCodePayloadRefused
	scanDiffers        = DeviceCodeDiffers
	scanProofSent      = "proof-sent"
	scanProofRefused   = "proof-refused"
)

var errSwapDiffers = errors.New("the code in the QR code that was scanned is not the code that this device shows, so no proof was sent. The other device may hold another policy than the one of the invite: cancel the invite there and invite again")

func (r deviceJoinRun) scanGiven() bool {
	return r.in.DeviceJoin != nil && (r.in.DeviceJoin.ScanStdin || r.in.DeviceJoin.ScanFile != "")
}

// swap is the new device's half of the role swap for rec: it reads the approver's payload, held to this invite and the
// reveal's device, and sends the proof with ProveInvite only when the code in it is this device's own. The payload's secret is
// used once, as the proof's key, which [join.DeviceToken.SwapProof] clears before anything is printed.
func (r deviceJoinRun) swap(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord) error {
	scan, err := r.scanned()
	if err != nil {
		return err
	}
	code, secret, err := r.start.token.ReadSwap(scan, rec.Approver)
	var refused *agentdoc.PayloadError
	switch {
	case errors.As(err, &refused):
		reason, line := payloadReason(refused)
		return r.swapAnswer(key, rec, scanPayloadRefused, reason, line)
	case err != nil:
		return err
	}
	proof, err := r.start.token.SwapProof(rec.Approver, r.start.keys.AdminPub, rec.Nonce, code, secret)
	switch {
	case errors.Is(err, join.ErrMismatch):
		return r.swapAnswer(key, rec, scanDiffers, "", errSwapDiffers)
	case err != nil:
		return err
	}
	switch err := r.calls.SendProof(ctx, proof); {
	case errors.Is(err, join.ErrProofRefused):
		return r.swapAnswer(key, rec, scanProofRefused, "", err)
	case err != nil:
		return r.proofNotSent(ctx, key, rec, err)
	}
	return r.swapAnswer(key, rec, scanProofSent, "", nil)
}

// proofNotSent ends a run whose ProveInvite call failed with sendErr by reading the invite and ending as its state says
// ([deviceJoinRun.stateEnd]), because a cancelled or ended invite is the usual cause. An invite that still reads joined, or a
// read that fails too, is the stop `service`, and a rerun with the scan sends the proof again.
func (r deviceJoinRun) proofNotSent(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord, sendErr error) error {
	switch _, state, err := r.calls.ReadInvite(ctx); {
	case errors.Is(err, join.ErrServedDeviceInvite):
		return r.refusedByService(key, rec, err)
	case err != nil, state == ownerv1.InviteState_INVITE_STATE_JOINED:
		return serviceStop(ctx, sendErr)
	default:
		return r.stateEnd(ctx, key, rec, state, r.waitUntil(rec.Expires))
	}
}

func (r deviceJoinRun) swapAnswer(key keys.Key, rec join.DeviceJoinRecord, found, reason string, line error) error {
	doc, err := r.codeDoc(key, rec)
	if err != nil {
		return err
	}
	doc.ScanResult, doc.PayloadReason = &found, nullIfEmpty(reason)
	return r.walkedTo(doc, line)
}

// scanned is the bytes that the app's camera read, from stdin or from PATH, read unchanged. PATH is opened by
// [localstate.OpenPrivateFile], which refuses a link and any file but a private regular file of this user's.
func (r deviceJoinRun) scanned() ([]byte, error) {
	if r.in.DeviceJoin.ScanStdin {
		return join.ReadScanInput(r.p.Admin.In)
	}
	f, err := localstate.OpenPrivateFile(r.in.DeviceJoin.ScanFile)
	if err != nil {
		return nil, fmt.Errorf("the scan can't be read, so no proof was sent: %w", err)
	}
	defer func() { _ = f.Close() }()
	return join.ReadScanInput(f)
}
