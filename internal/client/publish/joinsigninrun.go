package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	signinStopWaitingAnswer = "waiting-answer"
	signinStopShowCode      = "show-code"
)

// signinConfirmDiffers is its own `input_result` word, not the `scan_result` or `code_result` one, because the app says
// another thing than for a role-swap code that differs.
const signinConfirmDiffers = "confirm-differs"

var (
	errSigninNotStored    = errors.New("the coordination service holds no join request of this device's, so nothing was revealed. Start the sign-in again")
	errSigninOtherRequest = errors.New("the coordination service served another join request under this device's request ID, which only a service that lies does, so nothing was revealed")
	errConfirmDiffers     = errors.New("that is not the confirmation code that your other device shows. Check it on that device and enter it again")
	errConfirmTypo        = errors.New("that is not a confirmation code. Check it on your other device and enter it again")
	errSigninSwapDiffers  = errors.New("the code in the QR code that was scanned is not the code that this device shows, so no proof was sent. Reject this request on the other device and sign in again")
)

// signinGaveUp is the line of a run that ended with no matching confirmation. The approver may have published the key when
// the codes matched, so the owner is told where it may be and how to remove it.
func signinGaveUp(label string) string {
	return fmt.Sprintf("This device took no policy from this join. Its key may already be in your policy, because your other device publishes it when the codes match: run tilism key revoke %s on another of your devices to remove it", label)
}

// signinJoinRunDoc always prints every key, with null for a value that the stop gives none, the label of a device that
// holds no record included.
type signinJoinRunDoc struct {
	V             int     `json:"v"`
	Label         *string `json:"label"`
	Code          *string `json:"code"`
	Payload       *string `json:"payload"`
	InputResult   *string `json:"input_result"`
	PayloadReason *string `json:"payload_reason"`
	Retry         *string `json:"retry"`
	Stop          string  `json:"stop"`
}

type signinRun struct {
	p       Publisher
	in      machine.SetupInput
	rec     join.SigninJoinRecord
	service *svc.Service
	key     keys.Key
	tokens  *keys.ReadKey
}

// continueSigninJoin is every finish after `request-sent`. No record is the stop `expired`, an end that the record keeps is
// printed again, and a run past the request's `ts` plus 600 by this device's clock takes only the confirmation of a signer
// that reads it, or ends `run-ended`. Otherwise it takes the first answer and ends at a second one, reveals N once, and
// then takes the owner's input or shows the code.
func (p Publisher) continueSigninJoin(ctx context.Context, in machine.SetupInput) error {
	lock, err := in.Lock.LockOwner(in.Paths)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	rec, found, err := join.ReadSigninJoin(in.Paths.Owner)
	switch {
	case err != nil:
		return err
	case !found:
		return signinRun{p: p}.expired(errStartAgain)
	case rec.Ended != "":
		return signinRun{p: p, rec: rec}.printEnd(nil)
	}
	r, err := p.openSigninRun(ctx, in, rec)
	switch {
	case err != nil:
		return err
	case rec.Matched:
		return r.takeBaseline(ctx, true)
	case !p.Admin.Now().Before(rec.End()):
		return r.afterRun(ctx)
	}
	served, err := r.read(ctx)
	if err != nil {
		return err
	}
	switch e, err := join.FirstAnswer(r.rec.E, served.GetAnswer()); {
	case errors.Is(err, join.ErrSecondAnswer):
		return r.end(join.SigninEndSecondAnswer, err)
	case e == nil:
		return r.show(signinJoinRunDoc{Stop: signinStopWaitingAnswer}, nil)
	case r.rec.E == nil:
		r.rec.E = e
		if err := join.WriteSigninJoin(in.Paths.Owner, r.rec); err != nil {
			return err
		}
	}
	revealed, err := r.revealOnce(ctx, served)
	if err != nil {
		return err
	}
	return r.input(ctx, revealed)
}

// openSigninRun opens the run of rec: its service, and the tokens of the admin key that signed the request, through
// [keys.Admin.BackupTokens], the 1 opener of an admin key's tokens for a device that no policy holds yet.
func (p Publisher) openSigninRun(ctx context.Context, in machine.SetupInput, rec join.SigninJoinRecord) (signinRun, error) {
	service, err := signinJoinService(rec.URL, rec.Pin)
	if err != nil {
		return signinRun{}, err
	}
	s, err := keys.Load(in.Paths.Owner)
	if err != nil {
		return signinRun{}, err
	}
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == rec.Label })
	if i < 0 {
		return signinRun{}, errors.New("the owner state holds no admin key of the label that the begin saved, so nothing was sent. Start the sign-in again")
	}
	tokens, err := p.Admin.BackupTokens(ctx, s.Keys[i])
	if err != nil {
		return signinRun{}, err
	}
	return signinRun{p: p, in: in, rec: rec, service: service, key: s.Keys[i], tokens: tokens}, nil
}

// read is the run's GetJoinRequest of its own request, held to the bytes that this device signed. A request that the
// service does not hold is the stop `expired`, because the yes spent the handle that a resend would need.
func (r signinRun) read(ctx context.Context) (*ownerv1.StoredJoinRequest, error) {
	served, err := coordinator.GetJoinRequest(ctx, r.service, r.rec.Tenant, r.tokens.Read, r.rec.RequestID)
	switch {
	case coordinator.Unauthenticated(err), connect.CodeOf(err) == connect.CodeNotFound:
		return nil, r.expired(errSigninNotStored)
	case err != nil:
		return nil, fmt.Errorf("the coordination service did not answer the read of this device's join request, so nothing was revealed: %w", err)
	case !bytes.Equal(served.GetRequest().GetPayload(), r.rec.Request):
		return nil, errSigninOtherRequest
	}
	return served, nil
}

// revealOnce reveals N only while neither the record nor served holds a reveal, and records it, so that no rerun reveals
// again. revealed is whether this run recorded the reveal, which makes it the run that shows the code first.
func (r *signinRun) revealOnce(ctx context.Context, served *ownerv1.StoredJoinRequest) (revealed bool, err error) {
	if r.rec.Revealed {
		return false, nil
	}
	if served.GetReveal() == nil {
		resp, err := coordinator.RevealJoinRequest(ctx, r.service, r.rec.Tenant, r.tokens.Call, r.rec.RequestID, r.rec.N)
		switch {
		case err != nil:
			return false, fmt.Errorf("the coordination service did not take this device's reveal. Run the same command again: %w", err)
		case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
			return false, fmt.Errorf("the coordination service refused this device's reveal (%s), so no code is shown", resp.GetRefusal())
		}
	}
	r.rec.Revealed = true
	return true, join.WriteSigninJoin(r.in.Paths.Owner, r.rec)
}

// input sends the camera's bytes with 8 fields to the role swap ([signinRun.swap]) and every other input to the confirmation,
// which the signer reads when it can ([signinRun.confirm]). The run's own reading of the owner's typed line or scan is the
// judge only for a signer that reads none.
func (r signinRun) input(ctx context.Context, revealed bool) error {
	view, err := r.rec.View()
	if err != nil {
		return err
	}
	conf, err := view.ConfirmReader(r.rec.End())
	if err != nil {
		return err
	}
	defer conf.Forget()
	f := r.in.SigninJoin
	now := r.p.Admin.Now()
	var judged error
	switch {
	case f.ScanStdin || f.ScanFile != "":
		scan, err := localstate.ReadOwnerInput(r.p.Admin.In, f.ScanStdin, f.ScanFile, "the scan", "nothing was taken", join.ReadScanInput)
		if err != nil {
			return err
		}
		judged = conf.MatchScan(scan, now)
		var refused *agentdoc.PayloadError
		if errors.As(judged, &refused) && refused.ForOtherReader {
			return r.swap(ctx, view, scan)
		}
	case f.CodeStdin || f.CodeFile != "":
		typed, err := localstate.ReadOwnerInput(r.p.Admin.In, f.CodeStdin, f.CodeFile, "the code that was typed", "nothing was taken", localstate.ReadCodeInput)
		if err != nil {
			return err
		}
		judged = conf.Match(typed, now)
	case revealed:
		return r.showCode(view, "", "", nil)
	default:
		judged = errNoOwnerInput
	}
	return r.confirm(ctx, view, judged)
}

func (r signinRun) confirmed(ctx context.Context, view join.SigninView, err error) error {
	var refused *agentdoc.PayloadError
	switch {
	case err == nil:
		return r.matched(ctx)
	case errors.Is(err, join.ErrSigninEnded):
		return r.end(join.SigninEndRunEnded, nil)
	case errors.As(err, &refused):
		reason, line := payloadReason(refused)
		return r.showCode(view, scanPayloadRefused, reason, line)
	case errors.Is(err, agentdoc.ErrTypo):
		return r.showCode(view, DeviceCodeTypo, "", errConfirmTypo)
	case errors.Is(err, join.ErrConfirmDiffers):
		return r.showCode(view, signinConfirmDiffers, "", errConfirmDiffers)
	}
	return err
}

// swap sends the proof with ProveJoinRequest only when the code in the approver's payload is this device's own. The secret is
// used once, as the proof's key, which [join.SigninView.SwapProof] clears before anything is printed.
func (r signinRun) swap(ctx context.Context, view join.SigninView, scan []byte) error {
	proof, err := view.SwapProof(scan)
	var refused *agentdoc.PayloadError
	switch {
	case errors.As(err, &refused):
		reason, line := payloadReason(refused)
		return r.showCode(view, scanPayloadRefused, reason, line)
	case errors.Is(err, join.ErrMismatch):
		return r.showCode(view, scanDiffers, "", errSigninSwapDiffers)
	case err != nil:
		return err
	}
	resp, err := coordinator.ProveJoinRequest(ctx, r.service, r.rec.Tenant, r.tokens.Call, r.rec.RequestID, proof[:])
	switch {
	case err != nil:
		return fmt.Errorf("the coordination service did not take this device's proof. Scan the code again: %w", err)
	case resp.GetVerdict() == ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED:
		return r.showCode(view, scanProofRefused, "", fmt.Errorf("the coordination service holds another proof for this request, or the request no longer waits for one (%s). Reject it on the other device and sign in again", resp.GetRefusal()))
	}
	return r.showCode(view, scanProofSent, "", nil)
}

// showCode prints the document of the code that the run shows, at the stop `show-code`. The code is computed again on
// every run from the record, which keeps none.
func (r signinRun) showCode(view join.SigninView, result, reason string, line error) error {
	code, err := view.Code()
	if err != nil {
		return err
	}
	payload, err := view.Payload(code)
	if err != nil {
		return err
	}
	shown := join.FormatCode(code)
	return r.show(signinJoinRunDoc{Code: &shown, Payload: &payload, InputResult: nullIfEmpty(result), PayloadReason: nullIfEmpty(reason), Stop: signinStopShowCode}, line)
}

func (r signinRun) end(end string, reason error) error {
	r.rec.Ended = end
	if err := join.WriteSigninJoin(r.in.Paths.Owner, r.rec); err != nil {
		return err
	}
	return r.printEnd(reason)
}

// printEnd prints the end that the record keeps. `joined` is exit 0, and every other end is exit 3 with 1 `tilism:` line of
// reason, when there is one.
func (r signinRun) printEnd(reason error) error {
	doc := signinJoinRunDoc{Stop: r.rec.Ended}
	if r.rec.Ended == join.SigninEndJoined {
		return r.write(doc, nil)
	}
	line := errors.New(signinGaveUp(r.rec.Label))
	if reason != nil {
		line = fmt.Errorf("%w. %s", reason, signinGaveUp(r.rec.Label))
	}
	return r.show(doc, line)
}

// expired writes the later finish's stop `expired` as the run document and not [signinJoinFinishDoc], because the app
// reads every later finish as 1 shape. It is exit 3 with line, the owner's way back, beside it.
func (r signinRun) expired(line error) error {
	return r.show(signinJoinRunDoc{Stop: signinStopExpired}, line)
}

// show prints doc beside line ([signinRun.write]), and is the run's exit 3.
func (r signinRun) show(doc signinJoinRunDoc, line error) error {
	if err := r.write(doc, line); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

func (r signinRun) write(doc signinJoinRunDoc, line error) error {
	if line != nil {
		say(r.p.Admin.Err, "tilism: %v\n", line)
	}
	doc.V, doc.Label = 1, nullIfEmpty(r.rec.Label)
	return jsondoc.Write(r.p.Admin.Out, doc)
}
