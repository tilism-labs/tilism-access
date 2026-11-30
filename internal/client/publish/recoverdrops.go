package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var (
	// errAppRecoverCarry is a head whose lost keys signed a record that the coordination service serves and that the drops would
	// let lapse. This build can't sign such a record again, so it signs nothing rather than let those revocations lapse.
	errAppRecoverCarry    = errors.New("a key of a lost device signed a record that the coordination service serves, and the drops would let what that record revokes stop acting. This tilism can't sign again what you keep of a lost device's revocations, so nothing was signed. Recover with a tilism that does")
	errAppRecoverLostHeld = errors.New("the head that the coordination service serves after the drops still holds a key of a lost device, so the recovery is not finished. The recovery record keeps the signed drops, and running the same command again sends them")
)

const (
	appRecoverWaitDrops   = "drops"
	appRecoverWaitPublish = "publish"
)

// The drops are sent from the recovery record and kept in no file, and a rerun sends them again. These are the words that tell
// the owner so, and the way to new drops after a refusal.
const (
	dropsHeld    = "The recovery record keeps the signed drops"
	dropsAgain   = "running the same command again sends them"
	dropsFinal   = "The recovery record lets go of the refused drops, because their signed bytes can't change"
	dropsResign  = "Running the same command again builds new drops for your yes"
	dropsGrants  = "Running the same command again sends them, with the recovery key"
	dropsKept    = dropsHeld + ", and " + dropsAgain + " with a new token"
	dropsNotSent = "the drops could not be sent to the coordination service. " + dropsHeld + ", and " + dropsAgain
)

// builtDrops is what 1 build of the drops made, before anything of it is recorded. The owner records that the recovery key signs
// with it post before the policy and the cuts.
type builtDrops struct {
	policy, keyList []byte
	records, cuts   [][]byte
	doc             policydoc.Doc
}

// appRevocation is the revocation of the app's recovery for the head that steps 4 and 6 followed and checked, so that the run
// follows the head once. Its publisher prints nothing, because stdout holds the document alone.
func (p Publisher) appRevocation(run appRecoverRun, s *keys.State, c appChoice) (revocation, error) {
	service, err := s.Service()
	if err != nil {
		return revocation{}, err
	}
	quiet := p
	quiet.Admin.Out = io.Discard
	return revocation{p: quiet, owner: run.paths.Owner, service: service, s: s, read: run.tokens, head: c.head, verifier: c.v}, nil
}

// appDrops lets go of recorded drops that no longer follow the head, or have expired, first ([revocation.liveDrops]). It then
// tests the kept IDs ([revocation.testKept]), so that nothing is built or signed before the test.
func (p Publisher) appDrops(ctx context.Context, run appRecoverRun, c appChoice, hash string) error {
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return err
	}
	r, err := p.appRevocation(run, &s, c)
	if err != nil {
		return err
	}
	if s.Recovery != nil && s.Recovery.Publish != nil {
		return errAppRecoverNotBuilt
	}
	next, err := r.liveDrops(run.paths.Owner)
	if err != nil {
		return err
	}
	kept, err := r.testKept(ctx)
	if err != nil {
		return err
	}
	switch {
	case s.Recovery == nil:
		return p.buildDrops(ctx, run, r, c, &s, kept)
	case s.Recovery.Drops.Signed:
		return p.sendSigned(ctx, run, r, c, &s, next)
	case kept.letGo > 0:
		return p.buildDrops(ctx, run, r, c, &s, kept)
	case s.Recovery.Drops.Hash == hash:
		return p.signDrops(ctx, run, r, c, &s, next, kept)
	}
	return p.waitAtDrops(run, r, c, &s, next)
}

// liveDrops lets go of dead drops in r.s and returns the zero document for them; drops built on another head than the one that r
// follows, or expired, are dead. The caller saves.
func (r revocation) liveDrops(dir string) (policydoc.Doc, error) {
	if r.s.Recovery == nil {
		return policydoc.Doc{}, nil
	}
	d := r.s.Recovery.Drops
	_, next, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
	if err != nil {
		return policydoc.Doc{}, err
	}
	if !r.followsHead(next) {
		r.s.LetGoDrops()
		return policydoc.Doc{}, nil
	}
	return next, nil
}

func (r revocation) followsHead(next policydoc.Doc) bool {
	head := r.head.Doc()
	return next.Version == head.Version+1 && next.Previous == r.head.Hash() && r.p.Admin.Now().Unix() < next.Expires
}

// buildDrops puts the marks of the drops on a copy of the state, so that none is ever saved. The test's let-go of IDs is saved in
// the same write.
func (p Publisher) buildDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, kept keptTest) error {
	built, err := p.newDrops(ctx, run, r, c, s, kept)
	if err != nil {
		return err
	}
	if err := r.carryHeld(ctx, built.doc); err != nil {
		return err
	}
	s.LetGoDrops()
	if err := s.SaveWaitingDrops(run.paths.Owner, built.policy, built.keyList, built.records, built.cuts); err != nil {
		return err
	}
	return p.waitAtDrops(run, r, c, s, built.doc)
}

// newDrops makes the policy from the head and not from policy.yaml, so that nothing that the file or the staged keys of this
// device hold reaches it.
func (p Publisher) newDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, kept keptTest) (builtDrops, error) {
	head := r.head.Doc()
	r.s = s
	perDevice, marked, err := r.reviewDevices(c.history, c.lost, func(string) (bool, error) { return true, nil })
	if err != nil {
		return builtDrops{}, err
	}
	now := p.Admin.Now()
	var revs []bundle.Revocation
	for _, picked := range perDevice {
		// The device's record names its agents alone: each admin key and break-glass key that the drops drop is revoked by a
		// cut of its own (below), so that a host on which 1 of them is still a recovery key skips only that key's cut.
		if agents := ofKind(picked, recovery.Agent); len(agents) > 0 {
			revs = append(revs, ownerRevocation(head.Tenant, linesOf(agents), now))
		}
	}
	chosen := slices.Concat(perDevice...)
	if err := signableWithout(head, marked, c.lost[0].Key, canon.Quote([]byte(c.lost[0].Label))); err != nil {
		return builtDrops{}, err
	}
	// The chain heads are read through s and not through marked, because a floor that rises is saved from the owner state.
	over, err := p.overHeadFile(ctx, run.paths, r.service, s, run.tokens.Read, head, withoutChosen(head, chosen), p.dropsSources(marked, c), "the drops")
	if err != nil {
		return builtDrops{}, err
	}
	if err := addsNoKey(head, over.out.Doc); err != nil {
		return builtDrops{}, err
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(over.out.Doc, policydoc.Hash(over.out.Raw)))
	if err != nil {
		return builtDrops{}, err
	}
	built := builtDrops{policy: over.out.Raw, keyList: keyList, doc: over.out.Doc}
	if built.records, err = drafts(kept.without(revs)); err != nil {
		return builtDrops{}, err
	}
	// The cuts are apart, because they post only once the chain holds the drops' policy, after the device's records.
	if built.cuts, err = drafts(kept.without(cutRevocations(head, over.out.Doc, now))); err != nil {
		return builtDrops{}, err
	}
	return built, nil
}

func drafts(revs []bundle.Revocation) ([][]byte, error) {
	out := make([][]byte, len(revs))
	for i, rev := range revs {
		_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
		if err != nil {
			return nil, fmt.Errorf("the record can't be made, so nothing was signed: %w", err)
		}
		out[i] = msg
	}
	return out, nil
}

// cutRevocations revoke each admin key and break-glass key of head that next lacks by 1 owner record per key, so that a host on
// which 1 of them is still a recovery key skips only that record. A recovery key of the head is left out, because no record may
// revoke it.
func cutRevocations(head, next policydoc.Doc, now time.Time) []bundle.Revocation {
	var lines []string
	for _, k := range head.AdminKeys.All() {
		if k.Kind != policydoc.KindRecovery && !slices.ContainsFunc(adminLines(next), func(l string) bool { return names.SameKey(l, k.Key) }) {
			lines = append(lines, k.Key)
		}
	}
	for _, line := range head.BreakGlass.All() {
		if !slices.ContainsFunc(breakGlassLines(next), func(l string) bool { return names.SameKey(l, line) }) {
			lines = append(lines, line)
		}
	}
	revs := make([]bundle.Revocation, len(lines))
	for i, line := range lines {
		revs[i] = ownerRevocation(head.Tenant, []string{line}, now)
	}
	return revs
}

func breakGlassLines(doc policydoc.Doc) []string {
	var lines []string
	for _, line := range doc.BreakGlass.All() {
		lines = append(lines, line)
	}
	return lines
}

// dropsSources are the head's policy with the keys of marked left out ([policy.NextSources]) and nothing that this device
// stages, which a recovery adds only by its own publish.
func (p Publisher) dropsSources(marked keys.State, c appChoice) policy.Sources {
	marked.Keys, marked.ReadKeyStaged, marked.Require = nil, false, 0
	head := c.head.Doc()
	src := policy.NextSources(marked, head, c.head.Hash(), p.Admin.Now(), p.Life)
	src.NarrowingKey, src.SyncKeys = head.NarrowingKey, head.SyncKeys
	return src
}

// withoutChosen is head without the break-glass keys and the agents of chosen, which is the file that the drops compile. The
// admin keys and read keys of chosen leave by their marks instead ([policy.NextSources]).
func withoutChosen(head policydoc.Doc, chosen []recovery.Key) policydoc.Doc {
	head.BreakGlass = canon.FilterList(head.BreakGlass, func(line string) bool {
		return !slices.ContainsFunc(chosen, func(k recovery.Key) bool { return k.Kind == recovery.BreakGlass && names.SameKey(k.Line, line) })
	})
	var gone []string
	for a := range head.Agents.All() {
		if slices.ContainsFunc(chosen, func(k recovery.Key) bool {
			return k.Kind == recovery.Agent && k.Name == a.Name && names.SameKey(k.Line, a.Value.Key)
		}) {
			gone = append(gone, a.Name)
		}
	}
	return policy.WithoutAgents(head, gone)
}

// addsNoKey refuses next, the policy of the drops, when it holds an admin key, a read key or an agent that head does not hold. A
// recovery publishes this device's keys in its own publish, never in the drops.
func addsNoKey(head, next policydoc.Doc) error {
	for _, k := range next.AdminKeys.All() {
		if !slices.ContainsFunc(adminLines(head), func(l string) bool { return names.SameKey(l, k.Key) }) {
			return fmt.Errorf("the drops would add the admin key %s, so nothing was signed", canon.Quote([]byte(k.Label)))
		}
	}
	for _, k := range next.ReadKeys.All() {
		if !slices.ContainsFunc(readLines(head), func(l string) bool { return names.SameKey(l, k.Key) }) {
			return fmt.Errorf("the drops would add the read key of the device %s, so nothing was signed", canon.Quote([]byte(k.Device)))
		}
	}
	for a := range next.Agents.All() {
		if held, ok := head.Agents.Get(a.Name); !ok || !names.SameKey(held.Key, a.Value.Key) {
			return fmt.Errorf("the drops would add the agent %s, so nothing was signed", canon.Quote([]byte(a.Name)))
		}
	}
	return nil
}

func readLines(doc policydoc.Doc) []string {
	var lines []string
	for _, k := range doc.ReadKeys.All() {
		lines = append(lines, k.Key)
	}
	return lines
}

// carryHeld refuses the drops whose policy is next while the coordination service serves a record that a key of a lost device
// signed and that the drops would carry, because this build can't sign that record's entries and retires again. A list past a
// host's room ([Publisher.listCap]), or a plan that refuses the records as too many, is the same stop, because nothing says
// that no record lapses.
func (r revocation) carryHeld(ctx context.Context, next policydoc.Doc) error {
	change := policydoc.CarryFor(r.head.Doc(), next)
	if len(change.Dropped) == 0 {
		return nil
	}
	pass := newCarryPass(r.verifier, change)
	list := func(ctx context.Context) iter.Seq2[*commonv1.Entry, error] {
		return listedEntries(ctx, r.service, r.s.Tenant, r.read.Read, r.p.listCap())
	}
	switch err := pass.run(ctx, list); {
	case errors.Is(err, errListPastHostTotal):
		return fmt.Errorf("%w: %w", errAppRecoverCarry, err)
	case err != nil:
		return fmt.Errorf("the records that the coordination service serves could not be read, so nothing was signed: %w", err)
	}
	plan, unjudged, err := planCarry(bundle.CarryInput{Change: change, Records: pass.records, Clock: r.p.Admin.Now()})
	switch {
	case err != nil:
		return fmt.Errorf("the records that a lost key signed could not be judged, so nothing was signed: %w", err)
	case unjudged != nil || len(plan.Records) > 0:
		return errAppRecoverCarry
	}
	return nil
}

// waitAtDrops words the drops from the head and the policy, so a rerun that finds the same drops prints the same document.
func (p Publisher) waitAtDrops(run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc) error {
	waiting := s.Recovery.Drops
	lines, err := r.dropsLines(next, c.lost, c.history)
	if err != nil {
		return err
	}
	doc := appRecoverDocOf(run.own.Admin, run.acct, *s)
	doc.Drops = &recoverAppDrops{Policy: waiting.Hash, Records: listOrEmpty(slices.Concat(s.KeptIDs(), waiting.Records)), Lines: lines}
	doc.WaitingFor = []string{appRecoverWaitDrops}
	if err := writeRecoverAppDoc(p.Admin.Out, doc); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// dropsLines come from the head, the policy and the walk that the head's run made, so that the lines of recorded drops are those
// of the build.
func (r revocation) dropsLines(next policydoc.Doc, lost []policydoc.AdminKey, history recovery.History) ([]string, error) {
	head := r.head.Doc()
	found := droppedBeside(head, next, lost)
	otherKey, err := r.agentsOfAnotherKey(ofKind(found, recovery.Agent))
	if err != nil {
		return nil, err
	}
	var lines []string
	for i, k := range lost {
		var b beside
		if i == 0 {
			b = besideOf(head.Delegations, next.Delegations, found, otherKey, keptRecoveryKeys(history, lost))
		}
		lines = append(lines, dropLines(k.Label, len(deviceReadKeys(head, k.Label, r.s.ReadKey)), b)...)
	}
	return lines, nil
}

func droppedBeside(head, next policydoc.Doc, lost []policydoc.AdminKey) []recovery.Key {
	labels := make([]string, len(lost))
	for i, k := range lost {
		labels[i] = k.Label
	}
	var out []recovery.Key
	for _, k := range head.AdminKeys.All() {
		if !slices.ContainsFunc(adminLines(next), func(l string) bool { return names.SameKey(l, k.Key) }) && !slices.ContainsFunc(lost, func(l policydoc.AdminKey) bool { return names.SameKey(l.Key, k.Key) }) {
			out = append(out, recovery.Key{Kind: recovery.Admin, Line: k.Key, Name: k.Label})
		}
	}
	for _, k := range head.ReadKeys.All() {
		if !slices.ContainsFunc(readLines(next), func(l string) bool { return names.SameKey(l, k.Key) }) && !slices.Contains(labels, k.Device) {
			out = append(out, recovery.Key{Kind: recovery.Read, Line: k.Key, Name: k.Device})
		}
	}
	for _, line := range head.BreakGlass.All() {
		if !slices.ContainsFunc(breakGlassLines(next), func(l string) bool { return names.SameKey(l, line) }) {
			out = append(out, recovery.Key{Kind: recovery.BreakGlass, Line: line})
		}
	}
	return append(out, droppedAgentsOf(head, next)...)
}

// signDrops signs exactly the recorded bytes with the recovery key and records the signatures in 1 save, before anything is
// posted, and then sends them. Nothing is asked of the key before the compile and the carry's stop have passed. Any failure
// before the save leaves the record as it was, with no signature in it.
func (p Publisher) signDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc, kept keptTest) error {
	dir := run.paths.Owner
	held := s.Recovery.Drops
	policyEntry, err := keys.RecoveryEntry(dir, held.Hash, keys.PolicyEntry)
	if err != nil {
		return err
	}
	keyListEntry, err := keys.RecoveryEntry(dir, held.KeyList, keys.KeyListEntry)
	if err != nil {
		return err
	}
	grants, compiles, err := p.dropsGrants(ctx, run, r, c, s, next, policyEntry.GetObject())
	switch {
	case err != nil:
		return err
	case !compiles:
		// Reached only if followsHead missed a moved head. It is kept so that the recovery key never signs bytes that
		// this head would not build, whichever check is wrong.
		return p.buildDrops(ctx, run, r, c, s, kept)
	}
	if err := r.carryHeld(ctx, next); err != nil {
		return err
	}
	var recorded []*commonv1.Entry
	for _, id := range held.Records {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		recorded = append(recorded, e)
	}
	recordSigs, err := p.signRecords(ctx, run, r, recorded)
	if err != nil {
		return err
	}
	g, err := p.Admin.AppRecoveryGate(ctx, run.key)
	if err != nil {
		return err
	}
	signed, err := g.SignPublish(gate.Publish{Policy: policyEntry.GetObject(), KeyList: keyListEntry.GetObject(), Grants: rawOf(grants)})
	if err != nil {
		return fmt.Errorf("the recovery key could not sign the drops, so nothing was recorded as signed: %w", err)
	}
	pair := &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: policyEntry.GetObject(), Sigs: [][]byte{signed.Policy}},
		Keylist: &commonv1.Entry{Object: keyListEntry.GetObject(), Sigs: [][]byte{signed.KeyList}},
	}
	if _, err := p.chained(ctx, run.paths, pair, r.head); err != nil {
		return fmt.Errorf("the signed drops do not follow the head, so nothing was recorded as signed: %w", err)
	}
	requests := make([]*ownerv1.PublishGrantsRequest, len(grants))
	for i, g := range signedGrantsOf(grants, signed.Grants) {
		requests[i] = g.req
	}
	sigs := keys.DropsSignatures{Policy: signed.Policy, KeyList: signed.KeyList, Records: recordSigs}
	if err := s.SaveSignedDrops(dir, sigs, requests); err != nil {
		return err
	}
	return p.sendSigned(ctx, run, r, c, s, next)
}

// sendSigned takes the agents and break-glass keys that the signed drops drop out of policy.yaml before it sends them. A run
// that failed after it saved the signatures never took them out, so every run does it again, which is safe because the removal
// leaves a file that no longer holds them as it is.
func (p Publisher) sendSigned(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc) error {
	if err := p.takeOut(run.paths, droppedBeside(r.head.Doc(), next, nil)); err != nil {
		return fmt.Errorf("the drops are signed and recorded, and policy.yaml still holds the agents or break-glass keys that they drop: %w", err)
	}
	return p.publishDrops(ctx, run, r, c, s)
}

// publishDrops sends the signed drops that s records and, on any answer but a refusal, follows the head again, because only the
// chain says what the coordinator took. A refused policy lets go of the record and stops the run. Cuts post only once the head is
// the drops' policy and all its grants documents went.
func (p Publisher) publishDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State) error {
	d := *s.Recovery.Drops
	refused, sent := p.sendRecordedDrops(ctx, run, r, d)
	if refused {
		s.LetGoDrops()
		if err := keys.Saved(p.Admin.Err, keys.Save(run.paths.Owner, *s)); err != nil {
			return fmt.Errorf("%w. The recovery record could not let go of them: %w", sent, err)
		}
		return sent
	}
	head, _, err := p.followAppHead(ctx, run, s)
	switch {
	case err != nil && sent != nil:
		return fmt.Errorf("%w. The head could not be followed again after it: %w", sent, err)
	case err != nil:
		return err
	case holdsLostKey(head.Doc(), s.ReadKey, c.lost) && sent != nil:
		return fmt.Errorf("%w. The coordination service answered the drops: %w", errAppRecoverLostHeld, sent)
	case holdsLostKey(head.Doc(), s.ReadKey, c.lost):
		return fmt.Errorf("%w. The coordination service answered that it took the drops", errAppRecoverLostHeld)
	case sent == nil && head.Hash() == d.Hash:
		if err := r.postCuts(ctx, run.paths.Owner, d); err != nil {
			return err
		}
	case sent != nil:
		return cutsUnposted(sent)
	}
	return errAppRecoverNotBuilt
}

// cutsUnposted names what failed after a send that stopped before the cuts, such as a grants upload after the policy landed,
// and is [errAppRecoverNotBuilt].
func cutsUnposted(err error) error {
	return fmt.Errorf("%w. No cut of the drops was posted, because the cuts post only after the drops' policy and every grants document of it: %w", errAppRecoverNotBuilt, err)
}

// postCuts posts the cuts of the signed drops d ([revocation.postAll]), which the caller does only once the head that the run
// followed is their policy, and after the grants documents of the policy.
func (r revocation) postCuts(ctx context.Context, dir string, d keys.RecordedDrops) error {
	_, cuts := d.Split()
	return r.postAll(ctx, dir, cuts)
}

// landedDrops sends the recorded grants documents again with their recorded signatures and then posts the cuts, for a run whose
// head is the drops' policy. The coordination service takes what it holds already as a duplicate, so a rerun sends nothing new.
func (p Publisher) landedDrops(ctx context.Context, run appRecoverRun, c appChoice) error {
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return err
	}
	if s.Recovery == nil || s.Recovery.Drops == nil || !s.Recovery.Drops.Signed || c.head.Hash() != s.Recovery.Drops.Hash {
		return nil
	}
	d := *s.Recovery.Drops
	r, err := p.appRevocation(run, &s, c)
	if err != nil {
		return err
	}
	pub, err := recordedPublication(run.paths.Owner, d, run.backup)
	if err != nil {
		return err
	}
	if _, err := r.p.sendGrants(ctx, r.service, run.paths, r.s, c.head.Doc(), pub, r.read.Call); err != nil {
		return cutsUnposted(err)
	}
	return r.postCuts(ctx, run.paths.Owner, d)
}

// holdsLostKey reports whether doc holds a key of the lost devices, other than own, this device's read key, which the review
// never drops.
func holdsLostKey(doc policydoc.Doc, own string, lost []policydoc.AdminKey) bool {
	return slices.ContainsFunc(lost, func(k policydoc.AdminKey) bool {
		return slices.ContainsFunc(adminLines(doc), func(l string) bool { return names.SameKey(l, k.Key) }) || len(deviceReadKeys(doc, k.Label, own)) > 0
	})
}

// sendRecordedDrops posts the records that go before the policy and then sends the pair and its grants documents with their
// recorded signatures, so that nothing is built or signed again. refused is that the coordination service refused the policy,
// which is final whatever its reason.
func (p Publisher) sendRecordedDrops(ctx context.Context, run appRecoverRun, r revocation, d keys.RecordedDrops) (refused bool, err error) {
	dir := run.paths.Owner
	others, _ := d.Split()
	if err := r.postAll(ctx, dir, others); err != nil {
		return false, err
	}
	pub, err := recordedPublication(dir, d, run.backup)
	if err != nil {
		return false, err
	}
	pl := plan{
		name: nameLater, call: r.read.Call, read: r.read.Read, head: r.head, tokenRefused: dropsKept,
		keptInRecord:  &recordWords{notSent: dropsNotSent, kept: dropsHeld, again: dropsAgain, final: dropsFinal},
		resign:        func(string) string { return dropsResign },
		refusalsFinal: true,
	}
	_, err = r.p.send(ctx, r.service, run.paths, r.s, "", pub, pl)
	var final *refusedForGood
	return errors.As(err, &final), err
}

func recordedPublication(dir string, d keys.RecordedDrops, own ssh.PublicKey) (publication, error) {
	policyEntry, err := keys.RecoveryEntry(dir, d.Hash, keys.PolicyEntry)
	if err != nil {
		return publication{}, err
	}
	keyList, err := keys.RecoveryEntry(dir, d.KeyList, keys.KeyListEntry)
	if err != nil {
		return publication{}, err
	}
	grants := make([]signedGrants, len(d.Grants))
	for i, g := range d.Grants {
		e, err := keys.RecoveryEntry(dir, g.Hash, keys.GrantsEntry)
		if err != nil {
			return publication{}, err
		}
		draft, err := bundle.ParseDraft(bundle.KindGrants, e.GetObject())
		if err != nil {
			return publication{}, fmt.Errorf("the recorded grants document of %s: %w", g.Server, err)
		}
		doc, _ := draft.DraftGrants()
		grants[i] = signedGrants{server: g.Server, version: doc.Version, hash: g.Hash, req: &ownerv1.PublishGrantsRequest{Grants: e}}
	}
	pair := &ownerv1.PublishPolicyRequest{Policy: policyEntry, Keylist: keyList}
	return publication{pair: pair, grants: grants, own: own, keepsBaseline: func() bool { return false }, resend: dropsGrants}, nil
}

// postAll posts the recorded records ids in their order and stops at the first that the coordination service does not store or
// hold already. A rerun posts them again, which signs nothing, because the record holds their signatures.
func (r revocation) postAll(ctx context.Context, dir string, ids []string) error {
	for _, id := range ids {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		if err := r.post(ctx, record{entry: e}); err != nil {
			return fmt.Errorf("the record %s of the drops: %w", id, err)
		}
	}
	return nil
}

func posted(s keys.State) bool { return len(s.RecoveryKept) > 0 }

type keptTest struct {
	served map[string]bundle.Revocation
	letGo  int
}

// without is revs less each record whose every key a kept record revokes already, so drops built after the test hold no record in
// the place of a kept one.
func (k keptTest) without(revs []bundle.Revocation) []bundle.Revocation {
	return slices.DeleteFunc(revs, func(rev bundle.Revocation) bool {
		for _, t := range rev.Add.All() {
			if !k.revokes(t.Key) {
				return false
			}
		}
		return true
	})
}

func (k keptTest) revokes(line string) bool {
	for _, rev := range k.served {
		for _, t := range rev.Add.All() {
			if t.Key != "" && names.SameKey(t.Key, line) {
				return true
			}
		}
	}
	return false
}

// testKept only lets go of kept IDs in r.s, for the caller to save, and a kept ID counts while its record is in force. A read
// that can't finish, such as a timeout, a failed page or a list past a host's room, and a retire that can't be judged, let go of
// nothing and are the error.
func (r revocation) testKept(ctx context.Context) (keptTest, error) {
	if len(r.s.RecoveryKept) == 0 {
		return keptTest{}, nil
	}
	held, err := r.readKept(ctx)
	if err != nil {
		return keptTest{}, fmt.Errorf("the records that the coordination service serves could not all be read, so every record that an earlier run signed is kept and nothing was built or signed: %w", err)
	}
	stored := func(yield func(bundle.Stored, error) bool) {
		for _, st := range held.stored {
			if !yield(st, nil) {
				return
			}
		}
	}
	retired, err := policydoc.RetirementsFrom(r.head.Doc(), "", stored)
	if err != nil {
		return keptTest{}, fmt.Errorf("the retires of the records that an earlier run signed could not be judged, so every one is kept and nothing was built or signed: %w", err)
	}
	var inDrops []string
	if d := r.s.Recovery; d != nil && d.Drops != nil {
		inDrops = d.Drops.Records
	}
	var gone []string
	for _, k := range r.s.RecoveryKept {
		_, served := held.revs[k.ID]
		isRetired := k.Device && slices.ContainsFunc(retired, func(t bundle.Retirement) bool { return t.Target == k.ID })
		if !slices.Contains(inDrops, k.ID) && (!served || isRetired) {
			gone = append(gone, k.ID)
			delete(held.revs, k.ID)
		}
	}
	r.s.LetGoKept(gone...)
	return keptTest{served: held.revs, letGo: len(gone)}, nil
}

type servedKept struct {
	revs   map[string]bundle.Revocation
	stored []bundle.Stored
}

// readKept reads the list once for [revocation.testKept]. An owner record is held only when a head's admin key verifies on it,
// because a record that no key of the head signed acts on no host.
func (r revocation) readKept(ctx context.Context) (servedKept, error) {
	trusted, _ := policydoc.RecordKeys(r.head.Doc(), bundle.NamespaceRevokeOwner)
	out := servedKept{revs: map[string]bundle.Revocation{}}
	kept := r.s.KeptIDs()
	for e, err := range listedEntries(ctx, r.service, r.s.Tenant, r.read.Read, r.p.listCap()) {
		if err != nil {
			return servedKept{}, err
		}
		if ns, ok := namespaceOf(e); !ok || ns != bundle.NamespaceRevokeOwner {
			continue
		}
		id, raw := bundle.RecordID(e.GetObject()), e.GetObject()
		draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, raw)
		if err != nil {
			continue
		}
		rev, _ := draft.DraftRevocation()
		isKept := slices.Contains(kept, id)
		if !isKept && !retiresAny(rev, kept) {
			continue
		}
		signers, err := verifiedSigners(ctx, r.verifier, e, bundle.NamespaceRevokeOwner, trusted)
		switch {
		case err != nil:
			return servedKept{}, fmt.Errorf("a signature on a record of the list could not be checked: %w", err)
		case len(signers) == 0:
			continue
		case isKept:
			out.revs[id] = rev
		}
		out.stored = append(out.stored, bundle.Stored{ID: id, Namespace: bundle.NamespaceRevokeOwner, Signers: signers, Load: func() ([]byte, error) { return raw, nil }})
	}
	return out, nil
}

func retiresAny(rev bundle.Revocation, ids []string) bool {
	for _, target := range rev.Retire.All() {
		if slices.Contains(ids, target) {
			return true
		}
	}
	return false
}

// dropsGrants compiles the grants documents of the recorded policy over the chain heads of its servers as they are now.
// compiles is false when the compile does not give the recorded bytes again, because the documents tie to the policy's hash.
func (p Publisher) dropsGrants(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc, recorded []byte) (grants []policy.HostGrants, compiles bool, err error) {
	src := p.dropsSources(*s, c)
	src.Expires, src.AdminKeys, src.ReadKeys = next.Expires, next.AdminKeys, next.ReadKeys
	over, err := p.overHeadFile(ctx, run.paths, r.service, s, run.tokens.Read, r.head.Doc(), next, src, "the drops")
	if err != nil {
		return nil, false, err
	}
	return over.out.Grants, bytes.Equal(over.out.Raw, recorded), nil
}

// signRecords has the recovery key sign each recorded record and returns the signatures in order. A record that
// [revocation.signed] does not make again to the same bytes is refused before the key signs it.
func (p Publisher) signRecords(ctx context.Context, run appRecoverRun, r revocation, recorded []*commonv1.Entry) ([][]byte, error) {
	sigs := make([][]byte, len(recorded))
	for i, e := range recorded {
		msg := e.GetObject()
		draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, msg)
		if err != nil {
			return nil, fmt.Errorf("the recorded record %d does not read, so nothing was signed: %w", i, err)
		}
		rev, _ := draft.DraftRevocation()
		sign := func(made []byte) ([]byte, error) {
			if !bytes.Equal(made, msg) {
				return nil, fmt.Errorf("the recorded record %d does not make the same bytes again, so nothing was signed", i)
			}
			g, err := p.Admin.AppRecoveryGate(ctx, run.key)
			if err != nil {
				return nil, err
			}
			if err := g.Register(bundle.NamespaceRevokeOwner, made); err != nil {
				return nil, err
			}
			return sshsig.Sign(g, bundle.NamespaceRevokeOwner, made)
		}
		rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, sign)
		if err != nil {
			return nil, err
		}
		got := rec.entry.GetSigs()
		if len(got) != 1 {
			return nil, fmt.Errorf("the record %d was made with %d signatures, not the recovery key's 1, so nothing was signed", i, len(got))
		}
		sigs[i] = got[0]
	}
	return sigs, nil
}

func droppedAgentsOf(head, next policydoc.Doc) []recovery.Key {
	var out []recovery.Key
	for a := range head.Agents.All() {
		if held, ok := next.Agents.Get(a.Name); !ok || !names.SameKey(held.Key, a.Value.Key) {
			out = append(out, recovery.Key{Kind: recovery.Agent, Line: a.Value.Key, Name: a.Name})
		}
	}
	return out
}

// takeOut takes the agents and the break-glass keys that the signed drops drop out of policy.yaml, so that the next publish
// from the file does not put them back. It prints nothing, because stdout holds the document alone.
func (p Publisher) takeOut(paths localstate.Paths, dropped []recovery.Key) error {
	edit := func(old []byte) ([]byte, error) {
		next, err := fileWithout(old, dropped)
		if err == nil && bytes.Equal(next, old) {
			return nil, errNothingToEdit
		}
		return next, err
	}
	if _, err := p.editPolicyFile(paths, edit, editWords{lead: "the drops are signed"}); err != nil && !errors.Is(err, errNothingToEdit) {
		return err
	}
	return nil
}
