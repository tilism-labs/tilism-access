package publish

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// The key list's send keeps no pair in a file: the join record keeps its signature, and a rerun sends it again. These are the
// words that the owner is told of that.
const (
	keyListHeld    = "The key list's signature is kept in this device's join record"
	keyListAgain   = "running the same command again sends it"
	keyListFinal   = "The join can't finish with this key list, because sending it again is refused the same way"
	keyListKept    = keyListHeld + ", and " + keyListAgain + " with a new token"
	keyListNotSent = "the key list could not be sent to the coordination service. " + keyListHeld + ", and " + keyListAgain
)

type newDeviceBaseline struct {
	p      Publisher
	in     machine.SetupInput
	admin  *gate.Gate
	held   signer.Held
	key    keys.Key
	steps  func(...step) error
	record baselineRecord
}

type baselineRecord interface {
	keyListSig() []byte
	keepKeyListSig(sig []byte) error
	refusedForGood(err error) error
	joined(ctx context.Context, s keys.State) error
}

func (r deviceJoinRun) baseline(key keys.Key, rec join.DeviceJoinRecord) newDeviceBaseline {
	return newDeviceBaseline{p: r.p, in: r.in, admin: r.start.admin, held: r.start.held, key: key, steps: r.steps,
		record: &inviteBaseline{r: r, key: key, rec: rec}}
}

type inviteBaseline struct {
	r   deviceJoinRun
	key keys.Key
	rec join.DeviceJoinRecord
}

func (b *inviteBaseline) keyListSig() []byte { return b.rec.KeyListSig }

func (b *inviteBaseline) keepKeyListSig(sig []byte) error {
	b.rec.KeyListSig = sig
	return writeRecord(b.r.in.Paths.Owner, b.rec)
}

func (b *inviteBaseline) refusedForGood(err error) error {
	return b.r.ended(b.key, b.rec, endRefused, err)
}

func (b *inviteBaseline) joined(ctx context.Context, s keys.State) error {
	return b.r.p.markJoined(ctx, b.r.in, s, b.rec, b.r.start.show)
}

// followSigner sends the signer the chain only once a verified head holds the device's keys: a walk whose head does not hold
// them, or that found no head, is returned as it is and sends nothing. The signer's own baseline marks that it followed, so the
// follow is taken once.
func (b newDeviceBaseline) followSigner(ctx context.Context, walk deviceWalk, w walked) walked {
	if !w.holds {
		return w
	}
	if err := b.admin.FollowFrom(signerChain(ctx, walk.v, walk.fetch, w.head, nil), b.held); err != nil {
		return signerRefusal(err, walk.anchor.Version)
	}
	return w
}

// signerRefusal is what err, the signer's refusal of step 7's follow, makes of the walk. A fork or an anchor off the chain is
// the device off the owner's chain, `fork_by` signer, and a refusal that clears with no act of the owner's is retried. A
// helper above the head is `helper-ahead` and every other refusal `helper-refused`, printed at once because only the owner
// clears it.
func signerRefusal(err error, anchor uint64) walked {
	switch {
	case errors.Is(err, signer.ErrOffChain):
		forkAt, ok := signer.ForkAt(err)
		if !ok {
			forkAt = anchor
		}
		return walked{offChain: true, forkAt: forkAt, forkBy: forkBySigner, err: err}
	case errors.Is(err, signer.ErrServedOffChain):
		return walked{err: err, retry: RetryService}
	case errors.Is(err, signer.ErrHelperAhead):
		return walked{err: err, retry: retryHelperAhead, atOnce: true}
	}
	if word, retry := followRetry(err); retry {
		return walked{err: err, retry: word}
	}
	return walked{err: err, retry: retryHelperRefused, atOnce: true}
}

// joined records the admin key's signature of the head's key list before it sends it, so a rerun at the same head signs
// nothing. A recorded signature that does not verify over this head's list is signed again, because the coordinator takes a
// list only beside its own policy. The head's policy.yaml is written before the state follows the head, so that state never
// lacks it.
func (b newDeviceBaseline) joined(ctx context.Context, walk deviceWalk, w walked) error {
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(w.head.Doc(), w.head.Hash()))
	if err != nil {
		return err
	}
	file, err := renderHeadPolicy(w.head)
	if err != nil {
		return err
	}
	if !keyListSignedBy(b.key, list, b.record.keyListSig()) {
		sign := func() error {
			sig, err := keys.SignKeyListBy(b.admin, b.key, list)
			if err != nil {
				return causedBy(stopSigner, fmt.Errorf("the admin key did not sign the key list, so it was not sent: %w", err))
			}
			return b.record.keepKeyListSig(sig)
		}
		if err := b.steps(step{"keylist_sig", sign}); err != nil {
			return err
		}
	}
	owner := b.in.Paths.Owner
	s, err := loadState(owner)
	if err != nil {
		return err
	}
	if err := s.Follow(w.head.Doc(), w.head.Bytes()); err != nil {
		return err
	}
	save := func() error { return causedBy(stopState, writeHeadPolicy(owner, file)) }
	if err := b.steps(step{"policy_yaml", save}); err != nil {
		return err
	}
	send := func() error { return b.sendKeyList(ctx, &s, walk, w, list, b.record.keyListSig()) }
	if err := b.steps(step{"keylist", send}); err != nil {
		// A key list that the service refuses for good is refused again by every rerun, so it ends the join.
		var final *refusedForGood
		if errors.As(err, &final) {
			return b.record.refusedForGood(err)
		}
		return err
	}
	return b.record.joined(ctx, s)
}

// joinAdvice is [revokeAdvice] for a signer that follows, whose baseline keeps the device from joining with its old key,
// and [rejoinAdvice] otherwise.
func joinAdvice(signerFollows bool, label string) string {
	if signerFollows {
		return revokeAdvice(label)
	}
	return rejoinAdvice(label)
}

func keyListSignedBy(k keys.Key, list, sig []byte) bool {
	if sig == nil {
		return false
	}
	pub, err := names.KeyLine(k.Pub)
	if err != nil {
		return false
	}
	_, err = sshsig.Verify([]ssh.PublicKey{pub}, policydoc.KeyListNamespace, list, sig)
	return err == nil
}

// sendKeyList sends list and sig beside w's head through [Publisher.sendPolicy], which records the head in s once the
// coordinator holds the pair. It writes nothing to stdout, which holds the document alone.
func (b newDeviceBaseline) sendKeyList(ctx context.Context, s *keys.State, walk deviceWalk, w walked, list, sig []byte) error {
	own, err := names.KeyLine(b.key.Pub)
	if err != nil {
		return err
	}
	pub := publication{
		pair: &ownerv1.PublishPolicyRequest{
			Policy:  &commonv1.Entry{Object: w.signed.Doc, Sigs: w.signed.Sigs},
			Keylist: &commonv1.Entry{Object: list, Sigs: [][]byte{sig}},
		},
		own: own, keepsBaseline: b.admin.KeepsBaseline,
	}
	// Only a signer that follows (`signer_follows`) took a baseline that keeps the device from joining with its old key.
	pl := plan{
		name: nameLater, call: walk.call, head: w.head, tokenRefused: keyListKept,
		keptInRecord: &recordWords{notSent: keyListNotSent, kept: keyListHeld, again: keyListAgain, final: keyListFinal},
		resign:       func(string) string { return joinAdvice(signerFollowsFrom(b.held), b.key.Label) },
	}
	quiet := b.p
	quiet.Admin.Out = io.Discard
	_, err = quiet.sendPolicy(ctx, walk.service, b.in.Paths, s, "", pub, pl)
	var failed *uploadFailed
	if errors.As(err, &failed) {
		return serviceStop(ctx, err)
	}
	return err
}

// markJoined settles the join ([Publisher.settleJoined]) before rec records that it ended `joined`, which step 2 of every
// rerun reads, and then prints that document at exit 0.
func (p Publisher) markJoined(ctx context.Context, in machine.SetupInput, s keys.State, rec join.DeviceJoinRecord, show func(deviceJoinDoc, error) error) error {
	if s.Head == nil {
		return errNoJoinedHead
	}
	key, err := joinKeyOf(s, rec)
	if err != nil {
		return err
	}
	if err := p.settleJoined(ctx, in.Paths, &s, in.DeviceJoin.Terminal()); err != nil {
		return err
	}
	rec.End, rec.DoneVersion, rec.DoneHash = endJoined, s.Head.Version, s.Head.Hash
	if err := writeRecord(in.Paths.Owner, rec); err != nil {
		return err
	}
	return show(deviceJoinDocOf(key, rec, "", endJoined), nil)
}

var errNoJoinedHead = errors.New("the owner state says that a policy is published and records no head, so it is no state that this form wrote. Move it away, or use another state directory (tilism --state DIR)")

// settleJoined pins the head's hosts and marks the owner mode done once s records its first head, before the join record says
// so. Each write is whole and comes before the record's, so a run that stops between them takes all again, where a pinned
// host counts as pinned.
func (p Publisher) settleJoined(ctx context.Context, paths localstate.Paths, s *keys.State, terminal bool) error {
	if err := p.pinJoinedHosts(ctx, paths, s, terminal); err != nil {
		return err
	}
	return causedBy(stopState, machine.SetState(paths.Mode, machine.Owner, machine.Done))
}

// pinJoinedHosts pins from the stored head, the one policy.yaml was written from, so that the file and the pins describe 1
// head. A host that can't be pinned, or a stored head that lapsed or that the state no longer matches, is no failure, because
// pinning nothing trusts nothing and a stopped join would otherwise be stuck.
func (p Publisher) pinJoinedHosts(ctx context.Context, paths localstate.Paths, s *keys.State, terminal bool) error {
	out := io.Discard
	if terminal {
		out = p.Admin.Out
	}
	head, err := p.StateHead(ctx, paths, *s)
	switch {
	case noHeadToPin(err):
		say(out, "This device pinned none of your servers, because %s. Run tilism login, and then tilism host add NAME for each server that you use, which pins it from your policy.\n", noPinReason(err))
		return nil
	case err != nil:
		return err
	}
	service, err := s.Service()
	if err != nil {
		return causedBy(stopState, err)
	}
	v, err := p.verifier(ctx, paths)
	if err != nil {
		return err
	}
	tokens, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return causedBy(stopSigner, err)
	}
	teller := p
	teller.Admin.Out = out
	unpinned, err := teller.pinAndTell(ctx, pinCall{paths: paths, service: service, s: s, read: tokens.Read, head: head, verifier: v})
	if err != nil {
		return err
	}
	tellUnpinned(out, unpinned, nil)
	return causedBy(stopState, keys.Saved(p.Admin.Err, keys.Save(paths.Owner, *s)))
}

// noHeadToPin is whether err from [Publisher.StateHead] says this device holds no head that it may pin from now:
// [policydoc.ErrExpired], [ErrNoStoredHead] or [ErrStateOffTheStoredHead]. A damaged record is none of these, and stays a
// failure.
func noHeadToPin(err error) bool {
	return errors.Is(err, policydoc.ErrExpired) || errors.Is(err, ErrNoStoredHead) || errors.Is(err, ErrStateOffTheStoredHead)
}

func noPinReason(err error) string {
	if errors.Is(err, policydoc.ErrExpired) {
		return "the policy that it stored has lapsed"
	}
	return "it holds no stored policy that its state follows"
}
