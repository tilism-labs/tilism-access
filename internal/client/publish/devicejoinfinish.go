package publish

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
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

// followSigner brings the signer from what it held at step 3 to w's head, a verified head that holds the device's keys. The
// signer's own baseline marks that it followed, so a rerun's follow from the head sends nothing.
func (r deviceJoinRun) followSigner(ctx context.Context, walk deviceWalk, w walked) walked {
	if err := r.start.admin.FollowFrom(signerChain(ctx, walk.v, walk.fetch, w.head, nil), r.start.held); err != nil {
		anchor, _ := r.start.token.Anchor()
		return signerRefusal(err, anchor)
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
func (r deviceJoinRun) joined(ctx context.Context, key keys.Key, rec join.DeviceJoinRecord, walk deviceWalk, w walked) error {
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(w.head.Doc(), w.head.Hash()))
	if err != nil {
		return err
	}
	file, err := renderHeadPolicy(w.head)
	if err != nil {
		return err
	}
	if !keyListSignedBy(key, list, rec.KeyListSig) {
		sign := func() error {
			sig, err := keys.SignKeyListBy(r.start.admin, key, list)
			if err != nil {
				return causedBy(stopSigner, fmt.Errorf("the admin key did not sign the key list, so it was not sent: %w", err))
			}
			rec.KeyListSig = sig
			return writeRecord(r.in.Paths.Owner, rec)
		}
		if err := r.steps(step{"keylist_sig", sign}); err != nil {
			return err
		}
	}
	s, err := loadState(r.in.Paths.Owner)
	if err != nil {
		return err
	}
	if err := s.Follow(w.head.Doc(), w.head.Bytes()); err != nil {
		return err
	}
	save := func() error { return causedBy(stopState, writeHeadPolicy(r.in.Paths.Owner, file)) }
	if err := r.steps(step{"policy_yaml", save}); err != nil {
		return err
	}
	send := func() error { return r.sendKeyList(ctx, &s, key, walk, w, list, rec.KeyListSig) }
	if err := r.steps(step{"keylist", send}); err != nil {
		// A key list that the service refuses for good is refused again by every rerun, so it ends the join.
		var final *refusedForGood
		if errors.As(err, &final) {
			return r.ended(key, rec, endRefused, err)
		}
		return err
	}
	return r.p.markJoined(ctx, r.in, s, rec, r.start.show)
}

// rejoinAdvice is the way back for a join whose key list the coordination service refuses for good. Only a signer that
// follows (`signer_follows`) took a baseline that keeps the device from joining with its old key.
func (r deviceJoinRun) rejoinAdvice(label string) string {
	return joinAdvice(r.start.signerFollows(), label)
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
func (r deviceJoinRun) sendKeyList(ctx context.Context, s *keys.State, key keys.Key, walk deviceWalk, w walked, list, sig []byte) error {
	own, err := names.KeyLine(key.Pub)
	if err != nil {
		return err
	}
	pub := publication{
		pair: &ownerv1.PublishPolicyRequest{
			Policy:  &commonv1.Entry{Object: w.signed.Doc, Sigs: w.signed.Sigs},
			Keylist: &commonv1.Entry{Object: list, Sigs: [][]byte{sig}},
		},
		own: own, keepsBaseline: r.start.admin.KeepsBaseline,
	}
	pl := plan{
		name: nameLater, call: walk.call, head: w.head, tokenRefused: keyListKept,
		keptInRecord: &recordWords{notSent: keyListNotSent, kept: keyListHeld, again: keyListAgain, final: keyListFinal},
		resign:       func(string) string { return r.rejoinAdvice(key.Label) },
	}
	quiet := r.p
	quiet.Admin.Out = io.Discard
	_, err = quiet.sendPolicy(ctx, walk.service, r.in.Paths, s, "", pub, pl)
	var failed *uploadFailed
	if errors.As(err, &failed) {
		return serviceStop(ctx, err)
	}
	return err
}

// markJoined pins the head's hosts and marks the owner mode done, then records that rec ended `joined` and prints that
// document at exit 0. Each write is whole and they come in that order, so a run that stops between them takes all of them
// again from the state.
func (p Publisher) markJoined(ctx context.Context, in machine.SetupInput, s keys.State, rec join.DeviceJoinRecord, show func(deviceJoinDoc, error) error) error {
	if s.Head == nil {
		return errors.New("the owner state says that a policy is published and records no head, so it is no state that this form wrote. Move it away, or use another state directory (tilism --state DIR)")
	}
	key, err := joinKeyOf(s, rec)
	if err != nil {
		return err
	}
	if err := p.pinJoinedHosts(ctx, in, &s); err != nil {
		return err
	}
	if err := machine.SetState(in.Paths.Mode, machine.Owner, machine.Done); err != nil {
		return causedBy(stopState, err)
	}
	rec.End, rec.DoneVersion, rec.DoneHash = endJoined, s.Head.Version, s.Head.Hash
	if err := writeRecord(in.Paths.Owner, rec); err != nil {
		return err
	}
	return show(deviceJoinDocOf(key, rec, "", endJoined), nil)
}

// pinJoinedHosts pins from the stored head, the one policy.yaml was written from, so that the file and the pins describe 1
// head. A host that can't be pinned, or a stored head that lapsed or that the state no longer matches, is no failure, because
// pinning nothing trusts nothing and a stopped join would otherwise be stuck.
func (p Publisher) pinJoinedHosts(ctx context.Context, in machine.SetupInput, s *keys.State) error {
	out := io.Discard
	if in.DeviceJoin.Terminal() {
		out = p.Admin.Out
	}
	head, err := p.StateHead(ctx, in.Paths, *s)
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
	v, err := p.verifier(ctx, in.Paths)
	if err != nil {
		return err
	}
	tokens, err := p.Admin.OpenReadKey(ctx, in.Paths.Owner, *s)
	if err != nil {
		return causedBy(stopSigner, err)
	}
	teller := p
	teller.Admin.Out = out
	unpinned, err := teller.pinAndTell(ctx, pinCall{paths: in.Paths, service: service, s: s, read: tokens.Read, head: head, verifier: v})
	if err != nil {
		return err
	}
	tellUnpinned(out, unpinned, nil)
	return causedBy(stopState, keys.Saved(p.Admin.Err, keys.Save(in.Paths.Owner, *s)))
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
