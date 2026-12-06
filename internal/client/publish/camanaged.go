package publish

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// The refusals of `tilism ca managed` and of [Publisher.bindHostedCA]. Each text is a sentence to the owner and holds no key
// material.
var (
	// ErrCANotHosted is a coordination service that hosts no routine CA: the release's table has no vendor relay key for
	// it, or the service answered `unimplemented`. Nothing was signed.
	ErrCANotHosted = errors.New("publish: your coordination service hosts no routine CA, so there is none to give yours to. " + hostCAAdvice)
	// ErrCAManagedGrants is a policy.yaml with grants that a routine CA held by Tilism Access can't have, which `tilism ca
	// managed` lists and refuses until they are dropped.
	ErrCAManagedGrants = errors.New("publish: nothing was signed and the hosted CA was not asked, because Tilism Access can't hold the routine CA while policy.yaml has these grants")
	// ErrCAHostedRefused is the hosted CA's own refusal of the bind job, which it gives only for an anchor that no tenant
	// has.
	ErrCAHostedRefused = errors.New("publish: the hosted CA refused to make a key for your account, so nothing was signed")
	// ErrCABindUnanswered is a bind that the coordination service never answered, in as many tries as it keeps the job for, or
	// before the margin that the context's deadline leaves ([bindMargin]).
	ErrCABindUnanswered = errors.New("publish: the hosted CA did not answer, so nothing was signed. Run this again in a minute")
	// ErrCAAnchorMoved is a head whose admin keys or threshold are no longer those that the hosted CA's key was made for, so
	// a publish under this binding would name a key that never signs.
	ErrCAAnchorMoved = errors.New("publish: your admin keys changed while the hosted CA made its key, so nothing was signed. Run this again")
)

const managedCommand = "tilism ca managed"

// maxBindCalls is how many times a bind that ends `unavailable` is sent again with the same request. The service holds each call
// for up to 25 seconds and keeps the job for 330, so 12 calls are the whole life of a job.
const maxBindCalls = 12

// bindMargin is how long before its context's deadline a bind gives up, so that the caller still has time to answer with its own
// document. A context with less than [bindMarginShare] times this left gives up that share of what is left instead.
const bindMargin = 5 * time.Second

const bindMarginShare = 5

const maxListed = 10

// ManagedCA is `tilism ca managed`: a publish that makes the hosted CA of Tilism Access the owner's routine CA, in 1 approval. It
// refuses in this order: [ErrNeedsTerminal], [ErrCAPairFirst], every refused grant at once ([ErrCAManagedGrants]),
// [ErrCANotHosted] and [ErrCAMoveDiffers]. Only then does it bind, because the bind's key waits in the hosted CA's pending slot
// for 24 hours whatever happens after it.
func (p Publisher) ManagedCA(ctx context.Context) error {
	if err := checkLife(p.Life); err != nil {
		return err
	}
	if err := p.needTerminal("ca managed publishes the policy that names the CA", managedCommand); err != nil {
		return err
	}
	if _, err := p.moveCAToHosted(ctx, nil); err != nil {
		return err
	}
	say(p.Admin.Out, "Tilism Access holds your routine CA now, and signs your agents' routine certificates once it has taken this policy.\n")
	return nil
}

// ManagedCAApp is [Publisher.ManagedCA] with no terminal, where the approval is the signer helper's window. That window does not
// show what the hosted CA can sign, so a head whose grants newly open a plain shell to the hosted CA ends at [CAConfirmStop]
// before the bind, until confirm is the hash that the stop printed.
func (p Publisher) ManagedCAApp(ctx context.Context, confirm string) (*keys.Head, error) {
	if err := checkLife(p.Life); err != nil {
		return nil, err
	}
	p.Admin.Terminal = false
	return p.moveCAToHosted(ctx, func(head policydoc.Parsed) error { return confirmedHostedWarnings(head, confirm) })
}

// moveCAToHosted: preview, when set, runs over the verified head before the hosted CA is asked for a key.
func (p Publisher) moveCAToHosted(ctx context.Context, preview func(head policydoc.Parsed) error) (*keys.Head, error) {
	move, err := p.managedMove(ctx, preview)
	if err != nil {
		return nil, err
	}
	return p.PublishCAMove(ctx, move)
}

// ErrCAConfirm is the `confirm-move` stop of `ca managed --json`: the owner has not seen the grants that open a plain shell to
// the hosted CA's key.
var ErrCAConfirm = errors.New("publish: the owner has not seen what the hosted CA could sign under these grants, so the hosted CA was not asked and nothing was signed")

// CAConfirmStop is [ErrCAConfirm] with what the app shows before it runs again with `--confirm-move HASH`: the warning for
// each grant that the move newly opens a plain shell for, and Hash over the head and those lines.
type CAConfirmStop struct {
	Err      error
	Hash     string
	Warnings []string
}

func (s CAConfirmStop) Error() string { return s.Err.Error() }

func (s CAConfirmStop) Unwrap() error { return s.Err }

// confirmedHostedWarnings is nil when the move opens no new plain shell or confirm is the hash of head and its warning
// lines. Otherwise it is a [CAConfirmStop] with a fresh hash, so that no yes covers a head that moved or a list that
// changed.
func confirmedHostedWarnings(head policydoc.Parsed, confirm string) error {
	warnings := policy.HostedCAWarnings(head.Doc())
	if len(warnings) == 0 {
		return nil
	}
	hash := hostedConfirmHash(head.Hash(), warnings)
	if confirm == hash {
		return nil
	}
	return CAConfirmStop{
		Err:  fmt.Errorf("%w. Show the owner these lines, and run again with --confirm-move=%s on the owner's yes", ErrCAConfirm, hash),
		Hash: hash, Warnings: warnings,
	}
}

// hostedConfirmHash is `sha256:` and the lower-case hex of SHA-256 over the head's hash and each warning, each field prefixed by
// its length, so that no 2 lists hash alike.
func hostedConfirmHash(headHash string, warnings []string) string {
	h := sha256.New()
	writeField(h, []byte(headHash))
	for _, w := range warnings {
		writeField(h, []byte(w))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// managedMove: preview, when set, runs over the head that the run follows once the compile is held to the CA alone, and before
// the hosted CA is asked for a key.
func (p Publisher) managedMove(ctx context.Context, preview func(head policydoc.Parsed) error) (move CAMove, err error) {
	err = p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		if err := checkLaterWithNoPair(paths, *s, ErrCANoHead, ErrCAPairFirst); err != nil {
			return err
		}
		if err := checkVendorGrants(paths); err != nil {
			return err
		}
		relay, err := p.RelayPins.Lookup(service)
		if err != nil {
			return fmt.Errorf("%w (%w)", ErrCANotHosted, err)
		}
		read, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
		if err != nil {
			return err
		}
		followed, verifier, err := p.FollowHead(ctx, paths, service, s, read.Read)
		if err != nil {
			return err
		}
		if err := p.checkCAAloneWouldDiffer(ctx, paths, service, s, read.Read, followed); err != nil {
			return err
		}
		if preview != nil {
			if err := preview(followed); err != nil {
				return err
			}
		}
		move, err = bindHostedCA(ctx, hostedBind{service: service, sign: read.Call, verifier: verifier, head: followed.Doc(), relay: relay})
		if err != nil {
			return err
		}
		anchored := move.beforeAsk
		move.beforeAsk = func(head policydoc.Doc) error {
			if err := anchored(head); err != nil {
				return err
			}
			p.sayManagedChoice(head, move)
			return nil
		}
		return nil
	})
	return move, err
}

// checkVendorGrants is [ErrCAManagedGrants] for each grant of policy.yaml that a vendor-held routine CA may not have, listed
// by its line. A CA move signs the CA alone, so policy.yaml must already match the head's grants.
func checkVendorGrants(paths localstate.Paths) error {
	data, err := policyFileData(paths)
	if err != nil {
		return err
	}
	found, err := policy.VendorFindings(data)
	switch {
	case err != nil:
		return fmt.Errorf("nothing was signed, because %w:\n%s\nFix them and run tilism publish, and then %s again", err, listFindings(found), managedCommand)
	case len(found) > 0:
		return CAGrantsStop{
			Err:   fmt.Errorf("%w:\n%s\nDrop them from policy.yaml, run tilism publish, and then %s again", ErrCAManagedGrants, listFindings(found), managedCommand),
			Found: found,
		}
	}
	return nil
}

// CAGrantsStop is [ErrCAManagedGrants] with each grant that rule 15 refuses, in policy.yaml's order. Err is the stop's sentence,
// which wraps ErrCAManagedGrants.
type CAGrantsStop struct {
	Err   error
	Found []policy.Finding
}

func (s CAGrantsStop) Error() string { return s.Err.Error() }

func (s CAGrantsStop) Unwrap() error { return s.Err }

// Listed is the first [maxListed] findings of s and the count of the rest.
func (s CAGrantsStop) Listed() (shown []policy.Finding, more int) {
	if len(s.Found) <= maxListed {
		return s.Found, 0
	}
	return s.Found[:maxListed], len(s.Found) - maxListed
}

func policyFileData(paths localstate.Paths) ([]byte, error) {
	data, err := policy.ReadFile(filepath.Join(paths.Owner, policy.FileName))
	if err != nil {
		return nil, refuseFile(paths, err)
	}
	return data, nil
}

func listFindings(found []policy.Finding) string {
	var b strings.Builder
	for i, f := range found {
		if i == maxListed {
			fmt.Fprintf(&b, "and %d more", len(found)-maxListed)
			break
		}
		fmt.Fprintf(&b, "%s\n", f)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// hostedBind is what 1 hosted CA binding needs of this device. relay is the vendor relay key that the release's table gave for
// the service, which is the only key that the check trusts.
type hostedBind struct {
	service  *svc.Service
	sign     coordinator.Signer
	verifier sigdoc.Verifier
	head     policydoc.Doc
	relay    ssh.PublicKey
}

// bindHostedCA asks the hosted CA for a key over the head's own anchor and holds the answer to [hostedca.Check] under b.relay
// alone. Every refusal ends the run with nothing signed, and a call that ends `unavailable` is sent again with the same request
// ([maxBindCalls]) until ctx's deadline is near.
func bindHostedCA(ctx context.Context, b hostedBind) (CAMove, error) {
	run, err := hostedRun(b.head)
	if err != nil {
		return CAMove{}, err
	}
	req := &ownerv1.BindHostedCARequest{AdminKeys: run.AdminKeys, Threshold: uint32(run.AdminThreshold), Nonce: run.Nonce[:]} //nolint:gosec // G115: the threshold is at most 15
	answer, err := sendBind(ctx, b, req)
	if err != nil {
		return CAMove{}, err
	}
	binding := answer.GetBinding()
	if binding == nil {
		return CAMove{}, fmt.Errorf("%w (%s)", ErrCAHostedRefused, answer.GetRefusal())
	}
	checked, err := hostedca.Check(ctx, b.verifier, b.relay, run, binding.GetObject(), binding.GetSigs())
	if err != nil {
		return CAMove{}, fmt.Errorf("the hosted CA's key could not be checked under Tilism Access's key, so nothing was signed and no key of yours names it: %w", err)
	}
	ca, err := names.KeyLine(checked.RoutineCA)
	if err != nil {
		return CAMove{}, fmt.Errorf("the hosted CA's key: %w", err)
	}
	return CAMove{CA: ca, Relay: b.relay, Name: names.HostedCAHost, Hosted: true, beforeAsk: holdsAnchorOf(run)}, nil
}

// hostedRun is the run that head makes: its tenant and anchor, and a nonce from a cryptographically secure source.
func hostedRun(head policydoc.Doc) (hostedca.Run, error) {
	run := hostedca.Run{Tenant: head.Tenant, AdminKeys: adminKeyLines(head), AdminThreshold: int(head.AdminThreshold)} //nolint:gosec // G115: the threshold is at most 15
	if _, err := rand.Read(run.Nonce[:]); err != nil {
		return hostedca.Run{}, fmt.Errorf("making the run's nonce: %w", err)
	}
	return run, nil
}

func adminKeyLines(head policydoc.Doc) []string {
	lines := make([]string, 0, head.AdminKeys.Len())
	for _, k := range head.AdminKeys.All() {
		lines = append(lines, k.Key)
	}
	return lines
}

// holdsAnchorOf checks a move bound under run: the head that the publish follows must have the run's admin keys and threshold,
// or the error is [ErrCAAnchorMoved].
func holdsAnchorOf(run hostedca.Run) func(policydoc.Doc) error {
	return func(head policydoc.Doc) error {
		if !run.HasAnchor(adminKeyLines(head), head.AdminThreshold) {
			return ErrCAAnchorMoved
		}
		return nil
	}
}

// sendBind is the call of [coordinator.BindHostedCA], sent again with the same req while it ends `unavailable`, at most
// [maxBindCalls] times. An answer of `unimplemented` is [ErrCANotHosted], and a call still held at [bindEnd] of ctx's deadline
// is cut and is [ErrCABindUnanswered]. A ctx that ends first by its own cancel or deadline returns the call's own error.
func sendBind(ctx context.Context, b hostedBind, req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
	callCtx, cancel := bindContext(ctx)
	defer cancel()
	for range maxBindCalls {
		if callCtx.Err() != nil {
			return nil, bindStopped(ctx, callCtx, callCtx.Err())
		}
		answer, err := coordinator.BindHostedCA(callCtx, b.service, b.head.Tenant, b.sign, req)
		switch {
		case connect.CodeOf(err) == connect.CodeUnavailable:
			continue
		case connect.CodeOf(err) == connect.CodeUnimplemented:
			return nil, fmt.Errorf("%w: %w", ErrCANotHosted, err)
		case err != nil:
			return nil, bindStopped(ctx, callCtx, err)
		}
		return answer, nil
	}
	return nil, ErrCABindUnanswered
}

func bindContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	return context.WithDeadline(ctx, bindEnd(deadline, time.Now()))
}

// bindEnd is [bindMargin] before deadline, or, when less than [bindMarginShare] times that is left at now, that share
// of the time left. A passed deadline is its own end.
func bindEnd(deadline, now time.Time) time.Time {
	left := deadline.Sub(now)
	if left <= 0 {
		return deadline
	}
	return deadline.Add(-min(bindMargin, left/bindMarginShare))
}

// bindStopped is [ErrCABindUnanswered] only when callCtx's own deadline ended the call while ctx lives, and otherwise err, so
// that a cancelled run or a refusal at the deadline is not reported as a CA that did not answer.
func bindStopped(ctx, callCtx context.Context, err error) error {
	if ctx.Err() == nil && callCtx.Err() != nil && endedByContext(err) {
		return ErrCABindUnanswered
	}
	return fmt.Errorf("asking the hosted CA for a key: %w", err)
}

func endedByContext(err error) bool {
	code := connect.CodeOf(err)
	return code == connect.CodeCanceled || code == connect.CodeDeadlineExceeded ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (p Publisher) sayManagedChoice(head policydoc.Doc, m CAMove) {
	say(p.Admin.Out, "Signing this gives your routine CA to Tilism Access. It will hold a key (%s) that can sign routine certificates on the accounts that your routine grants open, and never root.\n", ssh.FingerprintSHA256(m.CA))
	switch from := caMovesFrom(head, m.Name); from {
	case "":
	case HostedCA:
		say(p.Admin.Out, "Your routine CA is Tilism Access's hosted CA already. Once this publish is out its old key signs nothing, and the new one signs in its place.\n")
	default:
		say(p.Admin.Out, "Your routine CA is on %s now. Once this publish is out %s signs nothing, and tilism ca uninstall %s removes its key.\n", from, from, from)
	}
}
