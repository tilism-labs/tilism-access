package publish

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var (
	// errAppRecoverCarry is a head whose lost keys signed a served record whose carry this build can't sign ([carryHeld]), so the
	// drops would let it lapse. Records that could not be judged are the same stop, and --drop-carry gets past both.
	errAppRecoverCarry = errors.New("a key of a lost device signed a record that the coordination service serves, and the drops would let a retire in it stop acting, or could not judge the records. This Tilism Access can't yet sign again a retire that you keep of a lost device's records, so nothing was signed. " + dropCarryWayOn)
	// errAppRecoverCarryTooLarge is a kept carry whose owner records pass the file that keeps a change ([changes.MaxBytes]),
	// so every carried entry would lapse unasked. The stop names --drop-carry as the way on, so a lost key that floods its
	// records can't stall the recovery.
	errAppRecoverCarryTooLarge = fmt.Errorf("the revocations of the lost devices' keys that the drops would sign again are more than a change file's %d MiB holds, so nothing was recorded. %s, and re-issue what you want of them in owner records of your own", changes.MaxBytes>>20, dropCarryWayOn)
	// errAppRecoverCarryLinesTooLarge is a kept carry whose description passes the helper's floor ([keys.MaxLinesBytes]). It is the
	// owner's choice as errAppRecoverCarryTooLarge is, and names the same way on.
	errAppRecoverCarryLinesTooLarge = fmt.Errorf("the description of the drops passes the 16,777,216 bytes that a description may take while the drops sign again revocations of the lost devices' keys, so nothing was recorded. %s, and re-issue what you want of them in owner records of your own", dropCarryWayOn)
	errAppRecoverLostHeld           = errors.New("the head that the coordination service serves after the drops still holds a key of a lost device, so the recovery is not finished. The recovery record keeps the signed drops, and running the same command again sends them")
	// errAppRecoverLostReadAlone is a head that holds a lost device's read key under a label that no lost admin key of the head
	// has, as after a thief replaced the lost admin key under its label. This build builds the drops from each lost admin key,
	// so it stops rather than build drops that leave the read key in force.
	errAppRecoverLostReadAlone = errors.New("the head holds a read key of a device that this recovery chose as lost, and no longer holds the admin key that was chosen for it, and this Tilism Access builds the drops only from a lost admin key that the head holds, so nothing was signed and the recovery is not finished. On another device of your account, run tilism key revoke with the label of the lost device, which removes the admin key that the head gives that label and the read key of that device, and then run this again")
)

const dropCarryWayOn = "Run the same command again with --drop-carry to drop them all in 1 step"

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

type builtDrops struct {
	keys.WaitingDrops
	doc policydoc.Doc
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

// appDrops lets go of waiting drops that no longer follow the head, or have expired, first ([revocation.liveDrops]), and then
// tests the kept IDs ([revocation.testKept]), so that nothing is built or signed before the test. s is the state that the run
// holds, which this step changes and saves, so that no step of the run reads another copy.
func (p Publisher) appDrops(ctx context.Context, run appRecoverRun, c appChoice, s *keys.State, answer machine.RecoverAppFlags, sent *resends) error {
	r, err := p.appRevocation(run, s, c)
	if err != nil {
		return err
	}
	if s.Recovery != nil && s.Recovery.Publish != nil {
		return errAppRecoverNotBuilt
	}
	if lostReadAlone(c.head.Doc(), *s, c.lost) {
		return errAppRecoverLostReadAlone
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
	case s.Recovery == nil || s.Recovery.Drops == nil:
		return p.buildDrops(ctx, run, r, c, s, kept, answer.DropCarry)
	case s.Recovery.Drops.Signed:
		// [Publisher.afterFollow] resends or stops on signed drops that the chain lacks, so these landed and the head that holds
		// a lost key again is a later one. Sending them again would only be refused as stale.
		return fmt.Errorf("the drops at version %d (%s) landed, and a later head holds a key of a lost device again, so nothing was signed and the recovery is not finished. On another device of your account, run tilism key revoke with the label of the lost device, and then run this again", s.Recovery.Drops.Version, s.Recovery.Drops.Hash)
	case kept.letGo > 0, answer.DropCarry:
		return p.buildDrops(ctx, run, r, c, s, kept, answer.DropCarry)
	case s.Recovery.Drops.Hash == answer.ConfirmDrops:
		return p.signDrops(ctx, run, r, c, s, next, kept, sent)
	}
	return p.waitAtDrops(run, s)
}

// liveDrops lets go of waiting drops that no longer follow the head in r.s and returns the zero document for them. Signed drops
// are returned as they are, because only the tests of [Publisher.afterFollow], run before this step, decide their death. The
// caller saves.
func (r revocation) liveDrops(dir string) (policydoc.Doc, error) {
	if r.s.Recovery == nil || r.s.Recovery.Drops == nil {
		return policydoc.Doc{}, nil
	}
	d := r.s.Recovery.Drops
	_, next, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
	if err != nil {
		return policydoc.Doc{}, err
	}
	if !d.Signed && !r.followsHead(next) {
		r.s.LetGoDrops()
		return policydoc.Doc{}, nil
	}
	return next, nil
}

func (r revocation) followsHead(next policydoc.Doc) bool {
	head := r.head.Doc()
	return next.Version == head.Version+1 && next.Previous == r.head.Hash() && r.p.Admin.Now().Unix() < next.Expires
}

// buildDrops puts the marks of the drops on a copy of the state, so that none is ever saved. The test's let-go of IDs and
// dropCarry, this run's --drop-carry, are saved in the same write, so that drops that a later run builds carry nothing either.
func (p Publisher) buildDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, kept keptTest, dropCarry bool) error {
	built, err := p.newDrops(ctx, run, r, c, s, kept, dropCarry || s.RecoveryDropCarry)
	if err != nil {
		return err
	}
	s.RecoveryDropCarry = s.RecoveryDropCarry || dropCarry
	s.LetGoDrops()
	if err := s.SaveWaitingDrops(run.paths.Owner, built.WaitingDrops); err != nil {
		return err
	}
	return p.waitAtDrops(run, s)
}

// newDrops makes the policy from the head and not from policy.yaml, so that nothing that the file or the staged keys of this
// device hold reaches it.
func (p Publisher) newDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, kept keptTest, dropCarry bool) (builtDrops, error) {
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
	if err := checkServerAccounts(p.Admin.Err, head, over); err != nil {
		return builtDrops{}, err
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(over.out.Doc, policydoc.Hash(over.out.Raw)))
	if err != nil {
		return builtDrops{}, err
	}
	cr, err := p.dropsCarry(ctx, run, r, s, over, keyList, kept, dropCarry)
	if err != nil {
		return builtDrops{}, err
	}
	built := builtDrops{WaitingDrops: keys.WaitingDrops{Policy: over.out.Raw, KeyList: keyList}, doc: over.out.Doc}
	if cr != nil {
		built.Carried = cr.pairs
	}
	if built.Records, err = drafts(kept.without(revs)); err != nil {
		return builtDrops{}, err
	}
	// The cuts are apart, because they post only once the chain holds the drops' policy, after the device's records.
	if built.Cuts, err = drafts(kept.without(cutRevocations(head, over.out.Doc, now))); err != nil {
		return builtDrops{}, err
	}
	carried, err := cr.text(head)
	if err != nil {
		return builtDrops{}, err
	}
	if built.Lines, err = r.dropsText(carried, over.out.Doc, c); err != nil {
		return builtDrops{}, err
	}
	if err := p.linesHeld(cr, built.Lines); err != nil {
		return builtDrops{}, err
	}
	facts, err := newDropsFacts(head, over.out.Doc, s.RecoveryLostDevices, cr, carried)
	if err != nil {
		return builtDrops{}, err
	}
	if facts.NotRevouched, err = notRevouchedOf(ctx, r.verifier, head, over.out.Doc, now); err != nil {
		return builtDrops{}, err
	}
	if built.Facts, err = facts.encode(); err != nil {
		return builtDrops{}, err
	}
	return built, nil
}

// notRevouchedOf is `not_revouched` of the drops whose policy is next: a recovering device keeps no host key document, so
// the re-vouch signs none again and leaves out every server that the drops keep. An error stops the build, which records
// nothing.
func notRevouchedOf(ctx context.Context, v sigdoc.Verifier, head, next policydoc.Doc, now time.Time) ([]string, error) {
	out, err := recovery.Revouch(ctx, recovery.RevouchIn{
		Head: head, Verifier: v, Chain: []recovery.Listing{{Version: head.Version, Hosts: hostNames(head)}},
		DroppedHosts: droppedHosts(head, next), KeptAdmins: adminLines(next), Now: now,
	})
	if err != nil {
		return nil, fmt.Errorf("the servers that the drops leave unvouched could not be judged, so nothing was recorded: %w", err)
	}
	_, left := revouchedDocs(out)
	return left, nil
}

func droppedHosts(head, next policydoc.Doc) []string {
	return slices.DeleteFunc(hostNames(head), func(h string) bool { return slices.Contains(hostNames(next), h) })
}

// linesHeld refuses the lines of drops that keep a carry when they pass the helper's floor ([keys.MaxLinesBytes]), because a
// change that keeps a carry is described in full. The stop is [errAppRecoverCarryLinesTooLarge], before anything is
// recorded, and its line names --drop-carry. Drops that carry nothing are described short ([carry.text]), so they pass.
func (p Publisher) linesHeld(cr *carry, lines []string) error {
	if cr == nil || len(cr.pairs) == 0 || keys.LinesFit(lines, cmp.Or(p.maxLinesOverride, keys.MaxLinesBytes)) == nil {
		return nil
	}
	return errAppRecoverCarryLinesTooLarge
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

// dropsCarry keeps every offered entry less what a kept record that the coordination service serves keeps already ([carry.held]),
// because a second copy would revoke again what the owner may have retired since. dropAll, the owner's --drop-carry, packs
// nothing, so the recovery key signs nothing again. A failure of the offer is [errAppRecoverCarry], whose line names --drop-carry.
func (p Publisher) dropsCarry(ctx context.Context, run appRecoverRun, r revocation, s *keys.State, over overCompiled, keyList []byte, kept keptTest, dropAll bool) (*carry, error) {
	c := compiled{policy: over.out.Raw, keyList: keyList, doc: over.out.Doc, grants: over.out.Grants, bases: over.bases, stuck: over.stuck}
	cr, err := p.plannedCarry(ctx, run.paths, r.service, s, run.tokens.Read, r.head, c)
	if err != nil || cr == nil {
		return cr, err
	}
	cr.held = slices.Collect(maps.Values(kept.served))
	if dropAll {
		cr.keep = keepEvery(nil)
		return cr, nil
	}
	if err := p.offer(cr, c); err != nil {
		return nil, fmt.Errorf("%w: %w", errAppRecoverCarry, err)
	}
	if err := carryHeld(cr); err != nil {
		return nil, err
	}
	offered, held := cr.keep, keptBy(cr.plan, cr.held)
	cr.keep = func(id string, retire bool, index int) bool {
		return offered(id, retire, index) && !held(id, retire, index).kept
	}
	if cr.pairs, err = p.packCarry(cr, bundle.PackCarry); err != nil {
		return nil, err
	}
	return cr, nil
}

// carryHeld refuses the kept carry cr when the records that a lost key signed could not be judged, when its plan carries a
// retire, which this build does not sign again ([errAppRecoverCarry]), and when its records are too large to keep
// ([errAppRecoverCarryTooLarge]). A retire stops it even beside entries, because signing the entries and letting the retire
// lapse would end what the owner retired.
func carryHeld(cr *carry) error {
	switch {
	case errors.Is(cr.unjudged, errListPastHostTotal):
		return fmt.Errorf("%w: %w", errAppRecoverCarry, cr.unjudged)
	case cr.unjudged != nil, slices.ContainsFunc(cr.carriedItems(), func(it carriedItem) bool { return it.retire }):
		return errAppRecoverCarry
	case cr.why != "":
		return errAppRecoverCarryTooLarge
	}
	return nil
}

// waitAtDrops prints the lines and the structured object that the drops' build recorded ([Publisher.newDrops]), so a rerun that
// finds the same drops prints the same document.
func (p Publisher) waitAtDrops(run appRecoverRun, s *keys.State) error {
	waiting := s.Recovery.Drops
	lines, err := keys.RecoveryLines(run.paths.Owner, waiting.Lines)
	if err != nil {
		return err
	}
	raw, err := keys.RecoveryFacts(run.paths.Owner, waiting.Facts)
	if err != nil {
		return err
	}
	facts, err := decodeDropsFacts(raw)
	if err != nil {
		return err
	}
	doc := appRecoverDocOf(run.own.Admin, run.acct, *s)
	doc.Drops = &recoverAppDrops{Policy: waiting.Hash, Records: listOrEmpty(slices.Concat(s.KeptIDs(), waiting.Records)), Lines: listOrEmpty(lines), dropsFacts: facts}
	doc.WaitingFor = []string{appRecoverWaitDrops}
	if err := writeRecoverAppDoc(p.Admin.Out, doc); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

// dropsText describes the drops in the order that `key revoke` shows the same change ([Publisher.compileOver]): the carry's
// lead, headlines first, then the lines of the drop, then the carry's listing of each record that a lost key signed.
func (r revocation) dropsText(carried carryText, next policydoc.Doc, c appChoice) ([]string, error) {
	drop, err := r.dropsLines(next, c.lost, c.history)
	if err != nil {
		return nil, err
	}
	return slices.Concat(carried.lead, drop, carried.tail()), nil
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
// posted, and then sends them. Nothing is asked of the key before the compile has passed. Any failure before the save leaves the
// record as it was, with no signature in it.
func (p Publisher) signDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc, kept keptTest, sent *resends) error {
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
		return p.buildDrops(ctx, run, r, c, s, kept, false)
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
	return p.publishDrops(ctx, run, r, sent)
}

// publishDrops sends the signed drops that the record of r.s holds and ends with [publishSent], so that
// [Publisher.recoverEngine] follows the head again, because only the chain says what the coordinator took.
func (p Publisher) publishDrops(ctx context.Context, run appRecoverRun, r revocation, sent *resends) error {
	if err := p.sendDrops(ctx, run, r, sent); err != nil {
		return err
	}
	return &publishSent{stop: errRecoverNoFurther}
}

// holdsLostKey reports whether doc holds an admin or read key of a device that s records as lost, other than s.ReadKey. It is the
// 1 test of a lost device's key for [phaseOf] and [headHoldsRecovery], so they never disagree on whether a head is free of the
// lost devices.
func holdsLostKey(doc policydoc.Doc, s keys.State) bool {
	return slices.ContainsFunc(adminLines(doc), s.IsRecoveryLost) ||
		slices.ContainsFunc(s.RecoveryLostDevices, func(label string) bool { return len(deviceReadKeys(doc, label, s.ReadKey)) > 0 })
}

// lostReadAlone reports whether doc holds a read key of a lost device under a label that none of the lost admin keys has,
// which the drops built from lost would leave in force ([errAppRecoverLostReadAlone]).
func lostReadAlone(doc policydoc.Doc, s keys.State, lost []policydoc.AdminKey) bool {
	return slices.ContainsFunc(s.RecoveryLostDevices, func(label string) bool {
		return len(deviceReadKeys(doc, label, s.ReadKey)) > 0 && !slices.ContainsFunc(lost, func(k policydoc.AdminKey) bool { return k.Label == label })
	})
}

// sendDrops takes the dropped keys out of policy.yaml, posts the records that go before the policy and sends the pair with its
// recorded signatures, so nothing is built or signed again. It returns nil once the policy was sent and not refused, for the
// caller to follow the head. A refusal is final: it lets go of the record and stops, except beside a recorded recovery publish,
// which keeps it.
func (p Publisher) sendDrops(ctx context.Context, run appRecoverRun, r revocation, sent *resends) error {
	dir := run.paths.Owner
	d, beside := *r.s.Recovery.Drops, r.s.Recovery.Publish
	_, next, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
	if err != nil {
		return err
	}
	if err := p.takeOut(run.paths, droppedBeside(r.head.Doc(), next, nil)); err != nil {
		return fmt.Errorf("the drops are signed and recorded, and policy.yaml still holds the agents or break-glass keys that they drop: %w", err)
	}
	if run.answer.DropCarry {
		say(p.Admin.Err, "tilism: %s, so --drop-carry changes nothing: their signed bytes can't change, and this run sends them as they are\n", dropsHeld)
	}
	others, _ := d.Split()
	if err := r.postAll(ctx, dir, others); err != nil {
		return err
	}
	pub, err := recordedPair(dir, d.Hash, d.KeyList, d.Grants, run.backup)
	if err != nil {
		return err
	}
	sent.sentPublish(d.Hash)
	_, err = r.p.sendPolicy(ctx, r.service, run.paths, r.s, "", pub, dropsPlan(r, beside))
	var final *refusedForGood
	switch {
	case !errors.As(err, &final):
		p.sayAnswer(err)
		return nil
	case beside != nil && !beside.EachAlone:
		return fmt.Errorf("%w. %s", errRecoverHelperForget, fmt.Sprint(err))
	case beside != nil:
		return err
	}
	r.s.LetGoDrops()
	if serr := keys.Saved(p.Admin.Err, keys.Save(dir, *r.s)); serr != nil {
		return fmt.Errorf("%w. The recovery record could not let go of them: %w", err, serr)
	}
	return err
}

func dropsPlan(r revocation, beside *keys.RecordedPublish) plan {
	const keptBeside = "The recovery record keeps the refused drops, because the recovery publish that it records was built on a head that held them, and lets go of them once they have expired"
	finalWords, wayOn := dropsFinal, dropsResign
	switch {
	case beside != nil && beside.EachAlone:
		finalWords, wayOn = keptBeside, "Running the same command again after then builds new drops for your yes"
	case beside != nil:
		finalWords, wayOn = keptBeside, fmt.Sprintf("The signer helper's forget-first-publish %s lets go of the recovery publish now, and the run after it lets go of the refused drops", beside.Hash)
	}
	return plan{
		name: nameLater, call: r.read.Call, read: r.read.Read, head: r.head, tokenRefused: dropsKept,
		keptInRecord:  &recordWords{notSent: dropsNotSent, kept: dropsHeld, again: dropsAgain, final: finalWords},
		resign:        func(string) string { return wayOn },
		refusalsFinal: true,
	}
}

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

// revokes reports whether a kept record of the tenant's scope revokes the key line. A carried record can be of 1 server's
// scope ([bundle.PackCarry]), which revokes the key nowhere else.
func (k keptTest) revokes(line string) bool {
	for _, rev := range k.served {
		if rev.Scope != names.ScopeTenant {
			continue
		}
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
	seen := newTenantPass(r.owner)
	defer r.keepSeen(ctx, seen)
	for e, err := range seen.entries(ctx, r.service, r.s.Tenant, r.read.Read, r.p.listCap()) {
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
// [revocation.signedUnder] does not make again to the same bytes is refused before the key signs it. The room of this device's
// own posts ([Publisher.postsFull]) is asked once of all of them, before the first signature.
func (p Publisher) signRecords(ctx context.Context, run appRecoverRun, r revocation, recorded []*commonv1.Entry) ([][]byte, error) {
	objects := make([][]byte, len(recorded))
	for i, e := range recorded {
		objects[i] = e.GetObject()
	}
	p.postsFull(r.owner, postsOf(objects))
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
		rec, err := r.signedUnder(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, sign, policydoc.CheckPolicyRecord)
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
	if _, err := p.editPolicyFile(paths, edit, editWords{lead: "the drops are signed"}); err != nil && !errors.Is(err, errNothingToEdit) && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
