package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	waitRemovalLostDevice = "lost-device"
	waitRemovalDrops      = "drops"
)

var (
	errRemovalHeld         = errors.New("removing another device has started on this device and isn't finished, so nothing was built. Finish it first: tilism status --json names it in removing")
	errRemovalThreshold    = errors.New("the account needs more than 1 approval for every change, and this form has no wait for more admin keys, so nothing was built. Run tilism key revoke LABEL on a Mac, which keeps the change for more admin keys")
	errRemovalNewKey       = errors.New("the head no longer holds this device's admin key, so nothing was built. This device needs a new key to join the account again")
	errRemovalNotCandidate = errors.New("the label names no device that could be lost, which is an admin key of the head, other than this device's own, that a read key of the head names as its device, so nothing was built")
	errRemovalNoVerdict    = errors.New("the coordination service gave no verdict, so the removal is not finished. Run this again, which sends the same bytes")
	errRemovalRefused      = errors.New("the coordination service refused the removal's pair, so nothing landed and the removed keys still sign on the account. The removal is cleared, and the way on is to start it again")
)

// RemovalStopID is the id of the stop that err ends a run of the removal with, and `other` for an end that no row of
// [stopIDs] names.
func RemovalStopID(err error) string { return stopOf(err) }

// RemovalPhase is the first phase of step 3 that holds, which [Removal.Phase] reads again on every run and nothing stores.
type RemovalPhase int

const (
	RemovalNone RemovalPhase = iota
	RemovalChosen
	// RemovalLetGo is a held record whose pair can never land.
	RemovalLetGo
	// RemovalSigned is a held record whose pair can still land on the head that the drops were built on.
	RemovalSigned
	// RemovalLanded is a held record whose recorded policy the verified chain holds.
	RemovalLanded
)

// RemovalView is what step 3 reads: the phase, and the choice that goes with it, which is the record's in the 3 phases that
// hold it, the state's in the chosen phase and zero in the none phase.
type RemovalView struct {
	Phase     RemovalPhase
	Label     string
	DropCarry bool
}

// RemovalRun is what a run's flags give the steps that build: the lost device's LABEL, the owner's yes to the drops whose
// policy is ConfirmDrops, or "" for none, and --drop-carry.
type RemovalRun struct {
	Label        string
	ConfirmDrops string
	DropCarry    bool
}

// RemovalEnd is the document's facts of where a step ended, as JSON for the parts whose types are the recovery's:
// Candidates is nil for `[]` and Drops nil for null. Waiting is the 1 `waiting_for` value, or "".
type RemovalEnd struct {
	Candidates     json.RawMessage
	ChainReached   *uint64
	Drops          json.RawMessage
	PostedTo       []string
	Refused        []string
	RevouchRefused []string
	Restore        []RestoreItem
	Threshold      *uint64
	Waiting        string
}

// Phase is step 3's read, with the stops that the state decides before any step: a held record of another LABEL than label
// is [errRemovalHeld], and while none is held, a pair of an earlier change that no publish can send is [ErrRemovalKeptChange]
// (step 2). It writes nothing.
func (m *Removal) Phase(ctx context.Context, label string) (RemovalView, error) {
	s := m.r.s
	if rec := s.Removal; rec != nil {
		if label != "" && label != rec.Label {
			return RemovalView{}, fmt.Errorf("%w. The held removal is of %s", errRemovalHeld, canon.Quote([]byte(rec.Label)))
		}
		phase, err := removalPhaseOf(ctx, m.paths.Owner, *s, m.r, m.view(ctx))
		return RemovalView{Phase: phase, Label: rec.Label, DropCarry: rec.DropCarry}, err
	}
	if err := m.earlierPairSendable(ctx); err != nil {
		return RemovalView{}, err
	}
	if len(s.RecoveryLostDevices) > 0 && len(s.RecoveryLost) > 0 {
		return RemovalView{Phase: RemovalChosen, Label: s.RecoveryLostDevices[0], DropCarry: s.RecoveryDropCarry}, nil
	}
	return RemovalView{Phase: RemovalNone}, nil
}

// removalPhaseOf is the phase of s for the revocation r: landed when the chain holds the recorded policy by its hash at any
// version, signed when that policy follows r's head and has not expired, and let go otherwise. A record with no signed
// drops, or a chain that can't say whether it holds the policy, is an error.
func removalPhaseOf(ctx context.Context, dir string, s keys.State, r revocation, at recoveryView) (RemovalPhase, error) {
	if s.Removal == nil {
		return RemovalNone, errors.New("the state holds no record of a removal to read a phase of")
	}
	if s.Recovery == nil || s.Recovery.Drops == nil || !s.Recovery.Drops.Signed {
		return RemovalNone, errors.New("the state holds the record of a removal and no signed drops, which the yes writes together, so nothing was done")
	}
	d := s.Recovery.Drops
	landed, err := at.onChain(ctx, d.Version, d.Hash)
	switch {
	case err != nil:
		return RemovalNone, fmt.Errorf("the chain could not say whether it holds the removal's policy, so nothing was done: %w", err)
	case landed:
		return RemovalLanded, nil
	}
	_, next, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
	if err != nil {
		return RemovalNone, err
	}
	if r.followsHead(next) {
		return RemovalSigned, nil
	}
	return RemovalLetGo, nil
}

func (m *Removal) view(ctx context.Context) recoveryView {
	return recoveryView{head: m.r.head, chain: signer.LinksOf(signerChain(ctx, m.r.verifier, m.fetch, m.r.head, nil))}
}

// earlierPairSendable refuses with [ErrRemovalKeptChange] a kept pair of another change that `publish --json` can't send: one
// that the service refused for good, one that another admin key signed, or one that waits for more of the head's admin keys. Any
// other pair goes first at the yes.
func (m *Removal) earlierPairSendable(ctx context.Context) error {
	kept, ok, err := pendingPair(ctx, filepath.Join(m.paths.Owner, localstate.PendingPublishFile))
	if err != nil || !ok {
		return err
	}
	if kept.Refused == changes.RefusedFinal {
		return fmt.Errorf("%w: the coordination service refused it for good", ErrRemovalKeptChange)
	}
	own, err := m.r.signingKey()
	if err != nil {
		return err
	}
	doc, err := kept.Doc()
	if err != nil {
		return err
	}
	// A kept console move carries the signature of a recovery key of the head, which `publish --json` sends as this device's
	// change, so it is never another admin key's.
	switch _, err := changes.Classify(kept, doc, []ssh.PublicKey{own}, changes.RecoveryKeys(m.r.head.Doc())); {
	case errors.Is(err, changes.ErrForeign):
		return fmt.Errorf("%w: another admin key signed it", ErrRemovalKeptChange)
	case err != nil:
		return err
	case m.r.head.Doc().AdminThreshold > 1:
		return fmt.Errorf("%w: it waits for more of the head's admin keys", ErrRemovalKeptChange)
	}
	return nil
}

// LetGo drops the removal's pair, and then in 1 write the record and the drops, keeping the choice, so a stop between the 2
// writes reruns this phase and builds for the same choice.
func (m *Removal) LetGo(ctx context.Context) error {
	if err := m.dropPair(ctx, true); err != nil {
		return err
	}
	s := m.r.s
	was := *s
	s.Removal = nil
	s.LetGoDrops()
	if err := keys.Saved(m.p.Admin.Err, keys.Save(m.paths.Owner, *s)); err != nil {
		*s = was
		return fmt.Errorf("the removal's pair can never land, and its record could not be let go of: %w", err)
	}
	return nil
}

// dropPair removes the removal's pair from the pending file, and dead also drops its grants documents. A pair whose policy the
// chain holds keeps them, because hosts take them from `tilism host push`.
func (m *Removal) dropPair(ctx context.Context, dead bool) error {
	file := filepath.Join(m.paths.Owner, localstate.PendingPublishFile)
	kept, ok, err := pendingPair(ctx, file)
	if err != nil || !ok || !removalPair(*m.r.s, kept) {
		return err
	}
	if !dead {
		if err := os.Remove(file); err != nil {
			return fmt.Errorf("the removal landed, and its pair in %s could not be removed: %w", file, err)
		}
		return nil
	}
	grants, err := keptGrants(kept)
	if err != nil {
		return err
	}
	return m.p.dropDeadPair(m.paths, file, grants)
}

func (m *Removal) Choose(ctx context.Context, run RemovalRun) (RemovalEnd, error) {
	end, err := m.choose(ctx, run)
	return withStopFacts(end, err)
}

func (m *Removal) choose(ctx context.Context, run RemovalRun) (RemovalEnd, error) {
	head := m.r.head.Doc()
	if head.AdminThreshold > 1 {
		return RemovalEnd{}, thresholdStop{errRemovalThreshold, head.AdminThreshold}
	}
	s := m.r.s
	chosen := len(s.RecoveryLostDevices) > 0 && len(s.RecoveryLost) > 0
	label := run.Label
	switch {
	case label == "" && !chosen:
		candidates, err := m.candidates()
		return RemovalEnd{Candidates: candidates, Waiting: waitRemovalLostDevice}, err
	case label == "":
		label = s.RecoveryLostDevices[0]
	}
	if chosen && label == s.RecoveryLostDevices[0] {
		lost := s.RecoveryLost[0]
		// Only a run that names LABEL removes a device that rejoined under it; a run with no LABEL goes on with the choice,
		// whose drops list the rejoined device for the owner to read.
		if run.Label == "" || run.ConfirmDrops != "" || run.DropCarry || !m.rejoined(label, lost) {
			return m.goOn(ctx, label, lost, run, s.RecoveryDropCarry || run.DropCarry)
		}
		if err := m.clearChoice(); err != nil {
			return RemovalEnd{}, err
		}
	}
	return m.buildNew(ctx, label, run.DropCarry)
}

func (m *Removal) goOn(ctx context.Context, label, lost string, run RemovalRun, dropCarry bool) (RemovalEnd, error) {
	if run.ConfirmDrops == "" {
		return m.buildEnd(ctx, label, lost, dropCarry)
	}
	switch err := m.Confirm(ctx, label, run.ConfirmDrops); {
	case errors.Is(err, ErrRemovalBuildAgain):
		// A yes that can't sign builds again on the head that holds now, which an earlier pair's send may have moved.
		if err := m.reopen(ctx); err != nil {
			return RemovalEnd{}, err
		}
		if m.r.head.Doc().AdminThreshold > 1 {
			return RemovalEnd{}, thresholdStop{errRemovalThreshold, m.r.head.Doc().AdminThreshold}
		}
		return m.buildEnd(ctx, label, lost, dropCarry)
	case err != nil:
		return RemovalEnd{}, err
	}
	return m.send(ctx)
}

func (m *Removal) buildNew(ctx context.Context, label string, dropCarry bool) (RemovalEnd, error) {
	own, err := m.ownAdminLine()
	if err != nil {
		return RemovalEnd{}, err
	}
	head := m.r.head.Doc()
	for _, k := range lostCandidates(head, own, m.r.s.ReadKey) {
		if k.Label == label {
			return m.buildEnd(ctx, label, k.Key, dropCarry)
		}
	}
	return RemovalEnd{}, staleChoice{errRemovalNotCandidate, head, lostCandidates(head, own, m.r.s.ReadKey), m.r.s.ReadKey}
}

func (m *Removal) buildEnd(ctx context.Context, label, lost string, dropCarry bool) (RemovalEnd, error) {
	d, err := m.Build(ctx, label, lost, dropCarry)
	if err != nil {
		return RemovalEnd{}, err
	}
	facts, err := decodeDropsFacts(d.Facts)
	if err != nil {
		return RemovalEnd{}, err
	}
	raw, err := json.Marshal(recoverAppDrops{Policy: d.Policy, Records: listOrEmpty(d.Records), Lines: listOrEmpty(d.Lines), dropsFacts: facts})
	if err != nil {
		return RemovalEnd{}, err
	}
	end := RemovalEnd{Drops: raw, Waiting: waitRemovalDrops}
	if d.ChainReached != 0 {
		reached := d.ChainReached
		end.ChainReached = &reached
	}
	return end, nil
}

// rejoined reports whether the head holds label under another admin key than lost while the state holds the choice's drops,
// which is a device that rejoined under label.
func (m *Removal) rejoined(label, lost string) bool {
	if d := m.r.s.Recovery; d == nil || d.Drops == nil {
		return false
	}
	for _, k := range m.r.head.Doc().AdminKeys.All() {
		if k.Label == label && !names.SameKey(k.Key, lost) {
			return true
		}
	}
	return false
}

func (m *Removal) clearChoice() error {
	s := m.r.s
	was := *s
	s.ClearRecoveryLost()
	s.LetGoDrops()
	if err := keys.Saved(m.p.Admin.Err, keys.Save(m.paths.Owner, *s)); err != nil {
		*s = was
		return err
	}
	return nil
}

func (m *Removal) candidates() (json.RawMessage, error) {
	own, err := m.ownAdminLine()
	if err != nil {
		return nil, err
	}
	head := m.r.head.Doc()
	docs, err := candidateDocsOf(head, lostCandidates(head, own, m.r.s.ReadKey), m.r.s.ReadKey)
	if err != nil {
		return nil, err
	}
	return json.Marshal(listOrEmpty(docs))
}

func (m *Removal) ownAdminLine() (string, error) {
	own, err := m.r.signingKey()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(own))), nil
}

func withStopFacts(end RemovalEnd, err error) (RemovalEnd, error) {
	var t thresholdStop
	var c staleChoice
	switch {
	case errors.As(err, &t):
		end.Threshold = &t.threshold
	case errors.As(err, &c):
		docs, cerr := candidateDocsOf(c.head, c.candidates, c.ownRead)
		if cerr == nil {
			end.Candidates, cerr = json.Marshal(listOrEmpty(docs))
		}
		if cerr != nil {
			return end, fmt.Errorf("%w, and its candidates could not be made: %w", err, cerr)
		}
	}
	return end, err
}

func (m *Removal) reopen(ctx context.Context) error {
	next, err := m.p.OpenRemoval(ctx, m.paths, m.r.s)
	if err != nil {
		return err
	}
	report := m.report
	*m = *next
	m.report = report
	return nil
}

func (m *Removal) app() Publisher {
	p := m.p
	p.Admin.Terminal, p.report = false, m.report
	return p
}

// Resend sends the removal's kept pair in the signed phase, after any kept pair of another change, writing it again from the
// record with no new approval when the pending file lacks it. An earlier pair whose send moved the head leaves the record in
// the let-go phase, which keeps the choice.
func (m *Removal) Resend(ctx context.Context) (RemovalEnd, error) {
	switch err := m.earlierPairFirst(ctx); {
	case errors.Is(err, ErrRemovalBuildAgain):
		return m.afterSend(ctx, false, nil)
	case err != nil:
		return RemovalEnd{}, err
	}
	switch held, ok, err := pendingPair(ctx, filepath.Join(m.paths.Owner, localstate.PendingPublishFile)); {
	case err != nil:
		return RemovalEnd{}, err
	case !ok || !removalPair(*m.r.s, held):
		if err := m.KeepPair(ctx); err != nil {
			return RemovalEnd{}, err
		}
	}
	return m.send(ctx)
}

// send sends the removal's kept pair and reads what came of it from the chain. A call with no verdict is the `service` stop
// and a refusal that is not final the `other` stop, which both keep the pair and the record. A final refusal for a helper
// that keeps a baseline is the `refused` stop, which clears the record and the choice.
func (m *Removal) send(ctx context.Context) (RemovalEnd, error) {
	_, err := m.app().publishApp(ctx, m.paths, m.r.s, "")
	var failed *uploadFailed
	var final *refusedForGood
	switch {
	case errors.As(err, &failed):
		return m.lists(RemovalEnd{}), fmt.Errorf("%w: %w", errRemovalNoVerdict, err)
	case errors.As(err, &final):
		return m.lists(RemovalEnd{}), m.refused(err)
	case err != nil:
		if _, stays, rerr := pendingPair(ctx, filepath.Join(m.paths.Owner, localstate.PendingPublishFile)); rerr != nil || stays {
			return m.lists(RemovalEnd{}), err
		}
	}
	return m.afterSend(ctx, true, err)
}

func (m *Removal) refused(err error) error {
	if cerr := m.clear(); cerr != nil {
		return fmt.Errorf("%w: %w, and the removal could not be cleared: %w", errRemovalRefused, err, cerr)
	}
	return fmt.Errorf("%w: %w", errRemovalRefused, err)
}

// clear drops the record, the drops and the choice in 1 write, for the ends after which nothing of the removal can land: a
// definite refusal and a moved head that still holds the lost key.
func (m *Removal) clear() error {
	s := m.r.s
	was := *s
	s.Removal = nil
	s.LetGoDrops()
	s.ClearRecoveryLost()
	if err := keys.Saved(m.p.Admin.Err, keys.Save(m.paths.Owner, *s)); err != nil {
		*s = was
		return err
	}
	return nil
}

// afterSend follows the head again after a send, because only the chain says what the coordination service took. A chain that
// holds the recorded policy lands whatever the send's own end was, and a definite refusal on the unmoved head is the `refused`
// stop. A moved head that still holds the lost key is the `head-moved` wait, with the record and the choice cleared.
func (m *Removal) afterSend(ctx context.Context, own bool, refusal error) (RemovalEnd, error) {
	if m.r.s.Removal == nil {
		return RemovalEnd{}, errors.New("the state holds no record of a removal to go on with after its send")
	}
	rec, lost, sentOn := *m.r.s.Removal, m.r.s.RecoveryLost, m.r.head.Hash()
	if err := m.reopen(ctx); err != nil {
		return RemovalEnd{}, err
	}
	phase, err := removalPhaseOf(ctx, m.paths.Owner, *m.r.s, m.r, m.view(ctx))
	switch {
	case err != nil:
		return RemovalEnd{}, err
	case phase == RemovalLanded:
		return m.Land(ctx)
	case m.r.head.Hash() == sentOn && refusal != nil:
		return m.lists(RemovalEnd{}), m.refused(refusal)
	case m.r.head.Hash() == sentOn:
		return m.lists(RemovalEnd{}), errors.New("the coordination service answered the send, and the chain that this device followed after it neither holds the removal's policy nor moved, so the removal is not finished. Run this again")
	case own && len(lost) > 0 && holdsAdminKey(m.r.head.Doc(), lost[0]):
		if err := m.dropPair(ctx, true); err != nil {
			return RemovalEnd{}, err
		}
		if err := m.clear(); err != nil {
			return RemovalEnd{}, err
		}
		return m.lists(RemovalEnd{Waiting: WaitHeadMoved}), nil
	}
	if err := m.LetGo(ctx); err != nil {
		return RemovalEnd{}, err
	}
	return m.Choose(ctx, RemovalRun{Label: rec.Label, DropCarry: rec.DropCarry})
}

func holdsAdminKey(doc policydoc.Doc, line string) bool {
	for _, k := range doc.AdminKeys.All() {
		if names.SameKey(k.Key, line) {
			return true
		}
	}
	return false
}

func (m *Removal) lists(end RemovalEnd) RemovalEnd {
	end.PostedTo, end.Refused = m.report.lists(m.r.head.Doc())
	return end
}

// Land sends the grants documents that the coordinator never took, posts the agents pair through the cut gate and uploads
// each re-signed host key document, building and signing nothing. Once nothing is left to send it ends the removal in 1 write
// ([keys.State.EndRemoval]). A call with no verdict is the `service` stop and any other error the `other` stop.
func (m *Removal) Land(ctx context.Context) (RemovalEnd, error) {
	app := m.app()
	// A pair that the follow adopts as the head is refused for the servers whose documents lag it
	// ([Publisher.refuseLaggingServers]), and those are the drops' own, which the resend below sends, so it is no stop here.
	if _, adopted, err := app.readyPlan(ctx, m.paths, m.r.service, m.r.s, true); err != nil && !adopted {
		return m.lists(RemovalEnd{}), landStop(ctx, err)
	}
	// The drops' own grants documents are sent again while the head is their policy, so that the agents pair never posts before
	// the coordinator has answered each ([Publisher.resendLandedGrants]).
	run, at, sent := appRecoverRun{paths: m.paths, tokens: m.r.read}, m.view(ctx), &resends{}
	if err := app.resendLandedGrants(ctx, run, m.r, at, sent); err != nil {
		return m.lists(RemovalEnd{}), landStop(ctx, err)
	}
	if err := m.p.passCutGate(ctx, run, m.r, at, sent); err != nil {
		return m.lists(RemovalEnd{}), landStop(ctx, err)
	}
	refused, err := m.uploadHostKeys(ctx)
	if err != nil {
		return m.lists(RemovalEnd{RevouchRefused: refused}), err
	}
	if err := m.dropPair(ctx, false); err != nil {
		return RemovalEnd{}, err
	}
	s := m.r.s
	was := *s
	s.EndRemoval()
	if err := keys.Saved(m.p.Admin.Err, keys.Save(m.paths.Owner, *s)); err != nil {
		*s = was
		return RemovalEnd{}, fmt.Errorf("the removal landed and sent everything, and its record could not be ended, so the rerun ends it: %w", err)
	}
	restore, err := m.restore(ctx)
	if err != nil {
		say(m.p.Admin.Err, "tilism: %v. tilism status --json reads it again\n", err)
		restore = []RestoreItem{}
	}
	return m.lists(RemovalEnd{RevouchRefused: refused, Restore: restore}), nil
}

// landStop is the `service` stop for a call that got no verdict ([callGotNoVerdict]), and err itself, the `other` stop, for
// any other.
func landStop(ctx context.Context, err error) error {
	if callGotNoVerdict(ctx, err) {
		return fmt.Errorf("%w: %w", errRemovalNoVerdict, err)
	}
	return err
}

// callGotNoVerdict reports whether err says that the coordination service gave no verdict: a [connect.Error] of the call
// itself, or a context that ended. Any other error is a verdict or this device's own, which a rerun meets again, so only these
// leave the rest to the rerun.
func callGotNoVerdict(ctx context.Context, err error) bool {
	_, call := errors.AsType[*connect.Error](err)
	return call || ctx.Err() != nil
}

// uploadHostKeys uploads each host key document that the drops re-sign and returns the servers whose copy it lets go. An
// upload with no verdict is the `service` stop, and any other refusal lets that document go with 1 `tilism:` line while the
// run goes on. Only the coordinator's refusal as not newer marks the server.
func (m *Removal) uploadHostKeys(ctx context.Context) ([]string, error) {
	s, dir := m.r.s, m.paths.Owner
	store, err := hosts.Load(dir)
	if err != nil {
		return nil, err
	}
	trust := enrol.KeptTrust{Verifier: m.r.verifier, Head: m.r.head.Doc()}
	var refused []string
	for _, hk := range s.Recovery.Drops.HostKeys {
		e, err := keys.RecoveryEntry(dir, hk.Hash, keys.HostKeyEntry)
		if err != nil {
			return refused, err
		}
		if len(e.GetSigs()) != 1 {
			return refused, fmt.Errorf("the removal's host key document of %s holds %d signatures, not the helper's 1", hk.Server, len(e.GetSigs()))
		}
		record, listed := store[hk.Server]
		kept := s.HostKeyDocs[hk.Server]
		if listed {
			kept = record.KeyDoc
		}
		if kept != nil && kept.Doc == string(e.GetObject()) {
			continue
		}
		rec, err := enrol.UploadKeyDoc(ctx, m.r.read.Call, m.r.service, s.Tenant, trust, kept, e.GetObject(), e.GetSigs()[0], m.p.Admin.Now())
		m.p.noteKeyDocAnswer(m.paths, s, hk.Server, err)
		switch {
		case errors.Is(err, enrol.ErrRefusedNotNewer):
			refused = append(refused, hk.Server)
		case callGotNoVerdict(ctx, err):
			return refused, fmt.Errorf("%w: %w", errRemovalNoVerdict, err)
		case err != nil:
			refused = append(refused, hk.Server)
			say(m.p.Admin.Err, "tilism: %v. The removal goes on without re-vouching %s, which needs adding again from a Mac, as a server of not_revouched does\n", err, hk.Server)
		case listed:
			record.KeyDoc = rec
			store[hk.Server] = record
			if err := hosts.Save(dir, store); err != nil {
				return refused, uploadNotKept(hk.Server, err)
			}
		default:
			s.KeepHostKeyDoc(hk.Server, rec)
			if err := keys.Saved(m.p.Admin.Err, keys.Save(dir, *s)); err != nil {
				return refused, uploadNotKept(hk.Server, err)
			}
		}
	}
	return refused, nil
}

func uploadNotKept(host string, err error) error {
	return fmt.Errorf("the coordination service holds the host key document of %s, and this device could not record it, so the rerun sends it again: %w", host, err)
}

func (m *Removal) restore(ctx context.Context) ([]RestoreItem, error) {
	anchor, err := followerAnchor(ctx, m.paths)
	if err != nil {
		return nil, err
	}
	s := m.r.s
	scan := removalScan{verifier: m.r.verifier, fetch: m.fetch, anchor: anchor, tenant: s.Tenant, head: m.r.head, now: m.p.Admin.Now(), cached: s.RemovalWalk}
	walk, _, err := scan.walk(ctx)
	if err != nil {
		return nil, fmt.Errorf("the removal is finished, and what the removals on the chain took could not be read: %w", err)
	}
	return restoreOf(takenItemsOf(walk.Items), m.r.head.Doc(), s.Dismissed), nil
}

// noteKeyDocAnswer marks host in s on a refusal as not newer ([enrol.ErrRefusedNotNewer]) and clears the mark when the service
// stored or held the document. It saves that mark alone onto the state on disk, never the rest of s, which the caller may hold
// half changed.
func (p Publisher) noteKeyDocAnswer(paths localstate.Paths, s *keys.State, host string, err error) {
	note := func(s *keys.State) bool {
		switch {
		case errors.Is(err, enrol.ErrRefusedNotNewer):
			changed := !slices.Contains(s.NotNewer, host)
			s.MarkNotNewer(host)
			return changed
		case err == nil:
			return s.ClearNotNewer(host)
		}
		return false
	}
	if !note(s) {
		return
	}
	saved, serr := keys.Load(paths.Owner)
	if serr == nil && note(&saved) {
		serr = keys.Saved(p.Admin.Err, keys.Save(paths.Owner, saved))
	}
	if serr != nil {
		say(p.Admin.Err, "tilism: the answer to the host key document of %s could not be recorded: %v\n", host, serr)
	}
}
