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
	errAppRecoverCarry = errors.New("a key of a lost device signed a record that the coordination service serves, and the drops would let what that record revokes stop acting. This tilism can't sign again what you keep of a lost device's revocations, so nothing was signed. Recover with a tilism that does")
	// errAppRecoverKept is a state that keeps the IDs of records that an earlier run signed. This build can't test them, so it
	// builds and signs nothing: drops built beside records that no coordinator holds could let a lost device's revocation lapse.
	errAppRecoverKept = errors.New("an earlier run of this recovery signed records that this tilism can't yet test against the coordination service, so nothing was built or signed. Recover with a tilism that does")
)

const appRecoverWaitDrops = "drops"

type builtDrops struct {
	policy, keyList []byte
	records         [][]byte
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

func (p Publisher) appDrops(ctx context.Context, run appRecoverRun, c appChoice, hash string) error {
	s, err := keys.Load(run.paths.Owner)
	if err != nil {
		return err
	}
	r, err := p.appRevocation(run, &s, c)
	if err != nil {
		return err
	}
	held := s.Recovery
	switch {
	case held != nil && held.Publish != nil:
		return errAppRecoverNotBuilt
	case held == nil || held.Drops == nil:
		return p.buildDrops(ctx, run, r, c, &s)
	}
	_, next, err := keys.RecoveryPolicy(run.paths.Owner, held.Drops.Version, held.Drops.Hash)
	if err != nil {
		return err
	}
	switch {
	case !r.followsHead(next):
		return p.buildDrops(ctx, run, r, c, &s)
	case held.Drops.Signed:
		return p.stopAtSigned(run.paths, r.head.Doc(), next)
	case held.Drops.Hash == hash:
		return p.signDrops(ctx, run, r, c, &s, next)
	}
	return p.waitAtDrops(run, r, c, &s, next)
}

func (r revocation) followsHead(next policydoc.Doc) bool {
	head := r.head.Doc()
	return next.Version == head.Version+1 && next.Previous == r.head.Hash() && r.p.Admin.Now().Unix() < next.Expires
}

// buildDrops puts the marks of the drops on a copy of the state, so that none is ever saved. A state that keeps IDs stops it
// before anything is built ([errAppRecoverKept]), because the kept IDs outlive the drops that [keys.State.LetGoDrops] lets go
// of.
func (p Publisher) buildDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State) error {
	if len(s.RecoveryKept) > 0 {
		return errAppRecoverKept
	}
	built, err := p.newDrops(ctx, run, r, c, s)
	if err != nil {
		return err
	}
	if err := r.carryHeld(ctx, built.doc); err != nil {
		return err
	}
	s.LetGoDrops()
	if err := s.SaveWaitingDrops(run.paths.Owner, built.policy, built.keyList, built.records); err != nil {
		return err
	}
	return p.waitAtDrops(run, r, c, s, built.doc)
}

// newDrops makes the policy from the head and not from policy.yaml, so that nothing that the file or the staged keys of this
// device hold reaches it.
func (p Publisher) newDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State) (builtDrops, error) {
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
	// The cuts come last, because they post only once the chain holds the drops' policy, after the device's records.
	revs = append(revs, cutRevocations(head, over.out.Doc, now)...)
	for _, rev := range revs {
		_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
		if err != nil {
			return builtDrops{}, fmt.Errorf("the record can't be made, so nothing was signed: %w", err)
		}
		built.records = append(built.records, msg)
	}
	return built, nil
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
	doc := appRecoverDocOf(run.own.Admin, run.acct)
	doc.Drops = &recoverAppDrops{Policy: waiting.Hash, Records: listOrEmpty(waiting.Records), Lines: lines}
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
// posted. Nothing is asked of the key before the compile and the carry's stop have passed. Any failure before the save leaves
// the record as it was, with no signature in it.
func (p Publisher) signDrops(ctx context.Context, run appRecoverRun, r revocation, c appChoice, s *keys.State, next policydoc.Doc) error {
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
		return p.buildDrops(ctx, run, r, c, s)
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
	return p.stopAtSigned(run.paths, r.head.Doc(), next)
}

// stopAtSigned takes the agents and break-glass keys that the signed drops drop out of policy.yaml on every run that finds them
// signed, because a run that failed after it saved the signatures never took them out. That is safe because the removal leaves a
// file that no longer holds them as it is.
func (p Publisher) stopAtSigned(paths localstate.Paths, head, next policydoc.Doc) error {
	if err := p.takeOut(paths, droppedBeside(head, next, nil)); err != nil {
		return fmt.Errorf("the drops are signed and recorded, and policy.yaml still holds the agents or break-glass keys that they drop: %w", err)
	}
	return errAppRecoverNotBuilt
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
