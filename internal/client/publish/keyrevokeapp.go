package publish

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var (
	// ErrRemovalKeptChange is the `kept-change` stop: this device keeps a signed pair of an earlier change that no publish can
	// send now, so the removal builds and signs nothing beside it, because the pending file holds 1 change.
	ErrRemovalKeptChange = errors.New("an earlier change is waiting, and this device keeps its signed pair, which no publish can send now, so nothing was built or signed. Cancel it first with tilism change cancel, and then run this again")
	// ErrRemovalService is the `service` stop: the send of an earlier change's pair got no answer, so the helper was not
	// asked, and the pair stays kept for the rerun.
	ErrRemovalService = errors.New("the coordination service gave no verdict on the earlier change that this device keeps, so the helper was not asked and nothing was signed. Run this again")
	// ErrRemovalBuildAgain is a yes that can't sign the recorded drops, because the verified head is not the one they were
	// built on, their policy is not the owner's HASH, or it has expired on this device's clock. Nothing was signed or
	// written, so no yes signs bytes that the owner did not see.
	ErrRemovalBuildAgain = errors.New("the drops that the owner said yes to are not the ones that this head would sign, so nothing was signed")
	errRemovalNoDrops    = errors.New("this device holds no drops of the removal for a yes to sign")
)

// Removal is the removal of a lost device from this device, over a state that the caller holds under the owner lock. It
// prints nothing on Out, because stdout holds the document alone, and each `tilism:` line goes on Err.
type Removal struct {
	p      Publisher
	paths  localstate.Paths
	r      revocation
	walked recovery.Walked
	// fetch reads versions through the read token alone, for [recovery.FindBase], because the walk's own fetch records
	// Seen, which only that walk reads.
	fetch  policydoc.Fetch
	report *appReport
}

// RemovalDrops are the waiting drops that a build recorded, as the `drops` wait prints them. `chain_reached` is 0 when
// the build found a base.
type RemovalDrops struct {
	Policy       string
	Records      []string
	Lines        []string
	Facts        json.RawMessage
	ChainReached uint64
}

// OpenRemoval follows the head and walks the chain to it from the newest key list that this device's admin key signed,
// and stops when the service gives none, because it may be withholding it. A head that lacks this device's admin key is
// the `new-key` stop ([errRemovalNewKey]). s is the state that the caller holds under the owner lock.
func (p Publisher) OpenRemoval(ctx context.Context, paths localstate.Paths, s *keys.State) (*Removal, error) {
	quiet := p
	quiet.Admin.Out = io.Discard
	r, err := quiet.openRevocation(ctx, paths, s, "")
	if err != nil {
		return nil, err
	}
	held, err := r.signingKey()
	if err != nil {
		return nil, err
	}
	if !holdsAdminKey(r.head.Doc(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(held)))) {
		return nil, errRemovalNewKey
	}
	lists, err := coordinator.ListKeyLists(ctx, r.service, s.Tenant, r.read.Read)
	if err != nil {
		return nil, fmt.Errorf("the key lists could not be read, so nothing was built: %w", err)
	}
	seen := &recovery.Seen{}
	walked, err := recovery.WalkChain(ctx, r.verifier, fetcher(r.service, s.Tenant, seen.Read(r.read.Read)), seen, lists, held, s.Tenant, &r.head, p.Admin.Now())
	switch {
	case errors.Is(err, recovery.ErrNoKeyList):
		return nil, fmt.Errorf("the coordination service gave no key list that the key %s signed, and every admin key signs its list when the first policy is published, so the service may be withholding it. What the lost key changed can't be reviewed without it, so nothing was built", canon.Quote([]byte(s.SignerLabel())))
	case err != nil:
		return nil, fmt.Errorf("what the lost key changed could not be reviewed, so nothing was built: %w", err)
	}
	return &Removal{p: quiet, paths: paths, r: r, walked: walked, fetch: fetcher(r.service, s.Tenant, r.read.Read), report: newAppReport()}, nil
}

// Build builds the drops of the lost key line lost, whose device is label, and records them with the choice in 1 write,
// signing nothing. A carry past its caps is the `carry` stop, and a record that holds a recovery's signed drops or its publish
// is refused before anything is built. An error leaves the state as it was.
func (m *Removal) Build(ctx context.Context, label, lost string, dropCarry bool) (RemovalDrops, error) {
	s := m.r.s
	switch {
	case s.Removal != nil:
		return RemovalDrops{}, fmt.Errorf("the state holds the record of a removal of %s, so no drops are built beside it", canon.Quote([]byte(s.Removal.Label)))
	case s.RecordHeld():
		return RemovalDrops{}, fmt.Errorf("%w, so no drops of a removal are built beside it", keys.ErrRecordHeld)
	}
	c := m.choice(label, lost)
	built, err := m.build(ctx, c, dropCarry)
	if err != nil {
		return RemovalDrops{}, err
	}
	// SaveWaitingDrops records the drops in place of any waiting ones, so nothing is let go of first. A write that fails leaves
	// state.json as it was, and s is put back to match it.
	was := *s
	s.ClearRecoveryLost()
	err = s.RecordLost(c.lost[0])
	if err == nil {
		s.RecoveryDropCarry = dropCarry
		err = keys.Saved(m.p.Admin.Err, s.SaveWaitingDrops(m.paths.Owner, built.WaitingDrops))
	}
	if err != nil {
		*s = was
		return RemovalDrops{}, err
	}
	out := RemovalDrops{Policy: s.Recovery.Drops.Hash, Records: listOrEmpty(s.Recovery.Drops.Records), Lines: built.Lines, Facts: built.Facts, ChainReached: built.reached}
	return out, nil
}

func (m *Removal) choice(label, lost string) appChoice {
	return appChoice{head: m.r.head, v: m.r.verifier, lost: removalLost(m.r.head.Doc(), label, lost), history: m.walked.History}
}

// removalLost are the keys that a removal of lost drops by device: lost, and the head's admin key under label when that is
// another key, which is a device that rejoined under label. The choice's key comes first, because the carry and the lines name
// it.
func removalLost(head policydoc.Doc, label, lost string) []policydoc.AdminKey {
	out := []policydoc.AdminKey{{Label: label, Key: lost}}
	for _, k := range head.AdminKeys.All() {
		switch {
		case names.SameKey(k.Key, lost):
			out[0] = k
		case k.Label == label:
			out = append(out, k)
		}
	}
	return out
}

type removalBuilt struct {
	keys.WaitingDrops
	reached uint64
}

// build builds the drops of c with this device's own admin key in the place of the recovery key. No record revokes a lost
// admin key, because only the policy drops it, and the review's marks are on a copy of the state, so that none is ever saved.
func (m *Removal) build(ctx context.Context, c appChoice, dropCarry bool) (removalBuilt, error) {
	p, r, s := m.p, m.r, m.r.s
	head := c.head.Doc()
	perDevice, marked, err := r.reviewDevices(c.history, c.lost, func(string) (bool, error) { return true, nil })
	if err != nil {
		return removalBuilt{}, err
	}
	if err := signableWithout(head, marked, c.lost[0].Key, canon.Quote([]byte(c.lost[0].Label))); err != nil {
		return removalBuilt{}, err
	}
	over, err := p.overHeadFile(ctx, m.paths, r.service, s, r.read.Read, head, withoutChosen(head, slices.Concat(perDevice...)), p.dropsSources(marked, c), "the removal")
	if err != nil {
		return removalBuilt{}, err
	}
	next := over.out.Doc
	if err := addsNoKey(head, next); err != nil {
		return removalBuilt{}, err
	}
	if err := checkServerAccounts(p.Admin.Err, head, over); err != nil {
		return removalBuilt{}, err
	}
	keyList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(next, policydoc.Hash(over.out.Raw)))
	if err != nil {
		return removalBuilt{}, err
	}
	cr, err := p.dropsCarry(ctx, appRecoverRun{paths: m.paths, tokens: r.read}, r, s, over, keyList, keptTest{}, dropCarry)
	if err != nil {
		return removalBuilt{}, err
	}
	agents, err := m.agentsPair(head, next, cr)
	if err != nil {
		return removalBuilt{}, err
	}
	size, err := m.requestSize(over, keyList, cr, agents)
	if err != nil {
		return removalBuilt{}, err
	}
	revouches, reached, err := m.revouch(ctx, c, next, size)
	if err != nil {
		return removalBuilt{}, err
	}
	built := removalBuilt{WaitingDrops: keys.WaitingDrops{Policy: over.out.Raw, KeyList: keyList}, reached: reached}
	if cr != nil {
		built.Carried, built.Entries = cr.pairs, requestEntriesOf(cr)
	}
	if agents != nil {
		built.Cuts = [][]byte{agents}
	}
	for _, cp := range revouches.Copies {
		built.HostKeys = append(built.HostKeys, keys.WaitingHostKey{Server: cp.Doc.Host, Doc: cp.Raw})
	}
	carried, err := cr.text(head)
	if err != nil {
		return removalBuilt{}, err
	}
	if built.Lines, err = r.dropsText(carried, next, c); err != nil {
		return removalBuilt{}, err
	}
	if err := p.linesHeld(cr, built.Lines); err != nil {
		return removalBuilt{}, err
	}
	facts, err := newDropsFacts(head, next, nil, cr, carried)
	if err != nil {
		return removalBuilt{}, err
	}
	facts.Devices = droppedDevicesBut(head, next, func(k policydoc.AdminKey) bool { return names.SameKey(k.Key, c.lost[0].Key) })
	facts.Revouched, facts.NotRevouched = revouchedDocs(revouches)
	if built.Facts, err = facts.encode(); err != nil {
		return removalBuilt{}, err
	}
	return built, nil
}

// requestEntriesOf are the entries of cr's request as the record keeps them, so that the yes sends the helper the records
// that the owner's lines were built from, whatever the coordination service lists by then.
func requestEntriesOf(cr *carry) []*commonv1.Entry {
	var out []*commonv1.Entry
	for _, e := range cr.requestEntries() {
		out = append(out, &commonv1.Entry{Object: e.Doc, Sigs: e.Sigs})
	}
	return out
}

// agentsPair is the canonical bytes of the agents' pair that the request carries after the carry's pairs, and nil when it
// carries none. A pair that fails the helper's checks is left out whole with 1 `tilism:` line on Err, because those agents'
// certificates lapse at their own expiry and the removal must go on.
func (m *Removal) agentsPair(head, next policydoc.Doc, cr *carry) ([]byte, error) {
	rev, agents := agentsPairOf(head, next, m.p.Admin.Now())
	if len(agents) == 0 {
		return nil, nil
	}
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, rev)
	if err != nil {
		return nil, fmt.Errorf("the record of the agents can't be made, so nothing was recorded: %w", err)
	}
	why, err := m.agentsPairLeftOut(cr, rev, raw)
	if err != nil {
		return nil, err
	}
	if why != "" {
		say(m.p.Admin.Err, "tilism: the drops leave out the record that ends the certificates of the removed keys of %s, because %s, so their certificates end at their own expiry\n", agentCount(agents), why)
		return nil, nil
	}
	cr.agents = agents
	return raw, nil
}

func (m *Removal) agentsPairLeftOut(cr *carry, rev bundle.Revocation, raw []byte) (string, error) {
	if cr == nil {
		return "the drops carry no record of a dropped key to check it beside", nil
	}
	if cr.change.ThresholdAbove1() {
		return "an admin_threshold above 1 carries no record of a dropped key", nil
	}
	if i := slices.IndexFunc(cr.servers, func(s bundle.CarryServer) bool { return s.InNext && !s.Bundled }); i >= 0 {
		return "the drops send no access rules for the server " + cr.servers[i].Name, nil
	}
	pairs, err := readPairs(cr.pairs)
	if err != nil {
		return "", err
	}
	// The carry's own pairs passed this check when they were packed, so a refusal now is the agents pair's.
	if err := bundle.CheckCarry(bundle.CarryInput{Change: cr.change, Records: cr.requested(), Servers: cr.servers}, append(pairs, rev)); err != nil {
		return "the helper would refuse it: no server's base lists them, or the policy or a server's bundle still holds their keys", nil //nolint:nilerr // a refusal leaves the pair out, and the removal goes on
	}
	if cr.size(pairs)+pairBytes(bundle.NamespaceRevokeOwner, raw) > m.p.afterPairFloor() {
		return "it would take the request to the helper past its 16,777,216 bytes", nil
	}
	return "", nil
}

// agentsPairOf is the owner record for the change from head to next that revokes the key of each agent of head that next
// lacks, less each key whose secret a key field of next holds, and those agents' names in name order. No agent left is no
// record.
func agentsPairOf(head, next policydoc.Doc, now time.Time) (bundle.Revocation, []string) {
	inPolicy := map[string]bool{}
	for _, k := range policydoc.CarryFor(head, next).PolicyKeys {
		inPolicy[sshsig.SecretID(k)] = true
	}
	var lines, agents []string
	for _, a := range droppedAgentsOf(head, next) {
		k, err := names.KeyLine(a.Line)
		if err != nil || inPolicy[sshsig.SecretID(k)] {
			continue
		}
		lines, agents = append(lines, a.Line), append(agents, a.Name)
	}
	slices.Sort(agents)
	return ownerRevocation(head.Tenant, lines, now), agents
}

func agentCount(agents []string) string {
	noun := "agents"
	if len(agents) == 1 {
		noun = "agent"
	}
	return strconv.Itoa(len(agents)) + " " + noun + " (" + strings.Join(agents, ", ") + ")"
}

func (p Publisher) afterPairFloor() int { return cmp.Or(p.maxAfterPairOverride, signer.MaxAfterPair) }

func (m *Removal) requestSize(over overCompiled, keyList []byte, cr *carry, agents []byte) (int, error) {
	n := 0
	if agents != nil {
		n = pairBytes(bundle.NamespaceRevokeOwner, agents)
	}
	if cr == nil {
		rest, err := m.p.sentRest(m.paths, m.r.s, compiled{policy: over.out.Raw, keyList: keyList, doc: over.out.Doc, grants: over.out.Grants})
		return n + rest, err
	}
	pairs, err := readPairs(cr.pairs)
	if err != nil {
		return 0, err
	}
	return n + cr.size(pairs), nil
}

// revouch is the re-vouch of the drops whose policy is next, in the room that the request has left after size. reached is
// `chain_reached`, the lowest version that FindBase verified, when it found no base, and 0 when it found one.
func (m *Removal) revouch(ctx context.Context, c appChoice, next policydoc.Doc, size int) (recovery.Revouches, uint64, error) {
	lost := make([]string, len(c.lost))
	for i, k := range c.lost {
		lost[i] = k.Key
	}
	base, err := recovery.FindBase(ctx, m.r.verifier, m.fetch, m.walked.Links, lost)
	if err != nil {
		return recovery.Revouches{}, 0, fmt.Errorf("the base of the removal could not be found, so nothing was recorded: %w", err)
	}
	kept, err := keptKeyDocs(m.paths, *m.r.s)
	if err != nil {
		return recovery.Revouches{}, 0, err
	}
	head := c.head.Doc()
	in := recovery.RevouchIn{
		Head: head, Verifier: m.r.verifier, Base: base.Version, Chain: m.walked.Listings, Kept: kept, NotNewer: m.r.s.NotNewer,
		DroppedHosts: droppedHosts(head, next),
		KeptAdmins:   adminLines(next), Room: m.p.afterPairFloor() - size, Now: m.p.Admin.Now(),
	}
	out, err := recovery.Revouch(ctx, in)
	if err != nil {
		return recovery.Revouches{}, 0, fmt.Errorf("the host key documents to re-vouch could not be judged, so nothing was recorded: %w", err)
	}
	var reached uint64
	if base.Version == 0 {
		reached = base.Reached
	}
	return out, reached, nil
}

func keptKeyDocs(paths localstate.Paths, s keys.State) (map[string]*hosts.KeptKeyDoc, error) {
	store, err := hosts.Load(paths.Owner)
	if err != nil {
		return nil, fmt.Errorf("%s could not be read, so nothing was recorded: %w", hosts.File, err)
	}
	return keyDocsOf(store, s.HostKeyDocs), nil
}

func keyDocsOf(store hosts.Hosts, unrecorded map[string]*hosts.KeptKeyDoc) map[string]*hosts.KeptKeyDoc {
	kept := maps.Clone(unrecorded)
	if kept == nil {
		kept = map[string]*hosts.KeptKeyDoc{}
	}
	for name, h := range store {
		if h.KeyDoc != nil {
			kept[name] = h.KeyDoc
		}
	}
	return kept
}

func revouchedDocs(rv recovery.Revouches) ([]revouchedDoc, []string) {
	revouched := make([]revouchedDoc, len(rv.Copies))
	for i, cp := range rv.Copies {
		revouched[i] = revouchedDoc{Server: cp.Doc.Host, Added: time.Unix(int64(cp.Added), 0).UTC().Format(time.RFC3339), UploadedHere: cp.UploadedHere} //nolint:gosec // G115: a ts is a Unix time after 1970
		if cp.ListedAfterBase != 0 {
			v := cp.ListedAfterBase
			revouched[i].ListedAfterBase = &v
		}
	}
	left := make([]string, len(rv.Left))
	for i, l := range rv.Left {
		left[i] = l.Host
	}
	return revouched, left
}

// Confirm is the owner's yes to the recorded drops whose policy hashes to hash: the helper signs exactly the recorded bytes in
// 1 `sign-publish` approval. Drops that are not the ones the owner saw, or that this head would not sign, are
// [ErrRemovalBuildAgain], with nothing asked or written. The owner's no is the `declined` stop ([signer.ErrDeclined]), which
// leaves the drops for the next yes.
func (m *Removal) Confirm(ctx context.Context, label, hash string) error {
	s, dir := m.r.s, m.paths.Owner
	d := s.Recovery
	if d == nil || d.Drops == nil || d.Drops.Signed || len(s.RecoveryLost) == 0 || len(s.RecoveryLostDevices) == 0 {
		return errRemovalNoDrops
	}
	_, next, err := keys.RecoveryPolicy(dir, d.Drops.Version, d.Drops.Hash)
	if err != nil {
		return err
	}
	// The choice that Build recorded is the label's, so a yes under another label is for drops that the owner did not see.
	if d.Drops.Hash != hash || !m.r.followsHead(next) || s.RecoveryLostDevices[0] != label {
		return ErrRemovalBuildAgain
	}
	if err := m.earlierPairFirst(ctx); err != nil {
		return err
	}
	lost, err := names.KeyLine(s.RecoveryLost[0])
	if err != nil {
		return err
	}
	sigs, grants, declined, err := m.sign(ctx, *d.Drops, next)
	if err != nil {
		return err
	}
	was := *s
	if declined {
		if err := m.withoutHostKeys(); err != nil {
			return err
		}
	}
	s.Removal = &keys.RemovalRecord{Label: label, Lost: ssh.FingerprintSHA256(lost), DropCarry: s.RecoveryDropCarry}
	if err := keys.Saved(m.p.Admin.Err, s.SaveSignedDrops(dir, sigs, grants)); err != nil {
		*s = was
		return err
	}
	return m.KeepPair(ctx)
}

// sign has the helper sign the recorded drops d, reading every recorded file through [keys.RecoveryEntry], which holds it to
// its hash. Drops whose compile does not give the recorded policy again are [ErrRemovalBuildAgain], before anything is asked
// of the helper.
func (m *Removal) sign(ctx context.Context, d keys.RecordedDrops, next policydoc.Doc) (sigs keys.DropsSignatures, grants []*ownerv1.PublishGrantsRequest, declined bool, err error) {
	p, r, s, dir := m.p, m.r, m.r.s, m.paths.Owner
	pub, err := recordedRequest(dir, d)
	if err != nil {
		return keys.DropsSignatures{}, nil, false, err
	}
	c := appChoice{head: r.head}
	src := p.dropsSources(*s, c)
	src.Expires, src.AdminKeys, src.ReadKeys = next.Expires, next.AdminKeys, next.ReadKeys
	over, err := p.overHeadFile(ctx, m.paths, r.service, s, r.read.Read, r.head.Doc(), next, src, "the removal")
	if err != nil {
		return keys.DropsSignatures{}, nil, false, err
	}
	if !bytes.Equal(over.out.Raw, pub.Policy) || (d.Cuts > 0 && !bundlesEvery(next, over.out.Grants)) {
		return keys.DropsSignatures{}, nil, false, ErrRemovalBuildAgain
	}
	pub.Grants = rawOf(over.out.Grants)
	g, err := p.Admin.SigningGate(ctx, *s)
	if err != nil {
		return keys.DropsSignatures{}, nil, false, err
	}
	g.WithFollow(signerChain(ctx, r.verifier, fetcher(r.service, s.Tenant, r.read.Read), r.head, over.bases.of(over.out.Grants)))
	p.postsFull(dir, postsOf(pub.Records))
	signed, err := g.SignPublish(pub)
	declined = errors.Is(err, signer.ErrExtrasDeclined)
	if err != nil && !declined {
		return keys.DropsSignatures{}, nil, false, followAdvice(err, s.SignerLabel())
	}
	pair := &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: pub.Policy, Sigs: [][]byte{signed.Policy}},
		Keylist: &commonv1.Entry{Object: pub.KeyList, Sigs: [][]byte{signed.KeyList}},
	}
	if _, err := p.chained(ctx, m.paths, pair, r.head); err != nil {
		return keys.DropsSignatures{}, nil, false, fmt.Errorf("the signed drops do not follow the head, so nothing was recorded as signed: %w", err)
	}
	sigs = keys.DropsSignatures{Policy: signed.Policy, KeyList: signed.KeyList, Records: signed.Records}
	if declined {
		return sigs, nil, true, nil
	}
	grants = make([]*ownerv1.PublishGrantsRequest, len(over.out.Grants))
	for i, sg := range signedGrantsOf(over.out.Grants, signed.Grants) {
		grants[i] = sg.req
	}
	sigs.HostKeys = signed.HostKeys
	return sigs, grants, false, nil
}

// recordedRequest is the `sign-publish` request of the recorded drops d without its grants documents, which the yes compiles
// again: every file read through [keys.RecoveryEntry], which holds it to its hash.
func recordedRequest(dir string, d keys.RecordedDrops) (gate.Publish, error) {
	policyEntry, err := keys.RecoveryEntry(dir, d.Hash, keys.PolicyEntry)
	if err != nil {
		return gate.Publish{}, err
	}
	keyListEntry, err := keys.RecoveryEntry(dir, d.KeyList, keys.KeyListEntry)
	if err != nil {
		return gate.Publish{}, err
	}
	pub := gate.Publish{Policy: policyEntry.GetObject(), KeyList: keyListEntry.GetObject()}
	for _, id := range d.Records {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return gate.Publish{}, err
		}
		pub.Records = append(pub.Records, e.GetObject())
	}
	for _, id := range d.Entries {
		e, err := keys.RecoveryEntry(dir, id, keys.RequestEntry)
		if err != nil {
			return gate.Publish{}, err
		}
		pub.Entries = append(pub.Entries, signer.Entry{Doc: e.GetObject(), Sigs: e.GetSigs()})
	}
	for _, hk := range d.HostKeys {
		e, err := keys.RecoveryEntry(dir, hk.Hash, keys.HostKeyEntry)
		if err != nil {
			return gate.Publish{}, err
		}
		pub.HostKeys = append(pub.HostKeys, e.GetObject())
	}
	return pub, nil
}

// withoutHostKeys lets go of the host key documents that a helper that signed the pair alone declined, and moves those
// servers to `not_revouched`, because no publish signs a host key document again. The caller saves, and puts s back when the
// save fails.
func (m *Removal) withoutHostKeys() error {
	s, dir := m.r.s, m.paths.Owner
	drops, rec := *s.Recovery.Drops, *s.Recovery
	servers := make([]string, len(drops.HostKeys))
	for i, hk := range drops.HostKeys {
		servers[i] = hk.Server
	}
	what := "the servers' access rules, which go with the next publish"
	if len(servers) > 0 {
		raw, err := keys.RecoveryFacts(dir, drops.Facts)
		if err != nil {
			return err
		}
		f, err := decodeDropsFacts(raw)
		if err != nil {
			return err
		}
		if raw, err = f.notRevouched(servers).encode(); err != nil {
			return err
		}
		if drops.Facts, err = keys.StoreFacts(dir, raw); err != nil {
			return err
		}
		what += fmt.Sprintf(". The host key documents of %s weren't re-vouched, so each of those servers needs adding again with tilism host add NAME from a device that can", strings.Join(servers, ", "))
	}
	drops.HostKeys, rec.Drops = nil, &drops
	s.Recovery = &rec
	say(m.p.Admin.Err, "tilism: the helper signed the removal's pair and declined what comes with it, so the pair is kept without %s\n", what)
	return nil
}

// KeepPair writes the removal's signed pair, its grants documents and the carry's owner records from the record's files
// into the pending file, with no new approval. It first takes the dropped agents and break-glass keys out of policy.yaml,
// so that no later publish puts them back. A pending file that holds another change's pair is [ErrRemovalKeptChange], with
// nothing written.
func (m *Removal) KeepPair(ctx context.Context) error {
	s, dir := m.r.s, m.paths.Owner
	if s.Removal == nil || s.Recovery == nil || s.Recovery.Drops == nil || !s.Recovery.Drops.Signed {
		return errors.New("the state holds no signed drops of a removal, so no pair was kept")
	}
	file := filepath.Join(dir, localstate.PendingPublishFile)
	switch held, ok, err := pendingPair(ctx, file); {
	case err != nil:
		return err
	case ok && !removalPair(*s, held):
		return ErrRemovalKeptChange
	}
	d := s.Recovery.Drops
	_, next, err := keys.RecoveryPolicy(dir, d.Version, d.Hash)
	if err != nil {
		return err
	}
	if err := m.p.takeOut(m.paths, droppedBeside(m.r.head.Doc(), next, nil)); err != nil {
		return fmt.Errorf("the drops are signed and recorded, and policy.yaml still holds the agents or break-glass keys that they drop: %w", err)
	}
	pub, err := recordedPair(dir, d.Hash, d.KeyList, d.Grants, nil)
	if err != nil {
		return err
	}
	kept := changes.Change{Pair: pub.pair, Grants: keptOf(pub.grants)}
	for _, id := range d.Records[:d.Carried] {
		e, err := keys.RecoveryEntry(dir, id, keys.RecordEntry)
		if err != nil {
			return err
		}
		kept.Records = append(kept.Records, changes.Record{Entry: e})
	}
	return writeChange(ctx, file, kept)
}

// pendingPair is the pair that the pending file keeps, and ok is false when it keeps none. Only a file that is not there keeps
// none: one that can't be read may hold a signed pair, which no write may replace, so its error is returned.
func pendingPair(ctx context.Context, file string) (kept changes.Change, ok bool, err error) {
	kept, err = changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return changes.Change{}, false, nil
	case err != nil:
		return changes.Change{}, false, err
	}
	return kept, true, nil
}

func bundlesEvery(next policydoc.Doc, grants []policy.HostGrants) bool {
	return !slices.ContainsFunc(hostNames(next), func(server string) bool {
		return !slices.ContainsFunc(grants, func(g policy.HostGrants) bool { return g.Server == server })
	})
}

// earlierPairFirst sends a kept pair of another change before the helper is asked, because the pending file holds 1 change and
// the removal must never sign a 2nd. A call with no verdict is [ErrRemovalService], a head other than the drops' after the send
// is [ErrRemovalBuildAgain], and a pair that stays kept is [ErrRemovalKeptChange].
func (m *Removal) earlierPairFirst(ctx context.Context) error {
	file := filepath.Join(m.paths.Owner, localstate.PendingPublishFile)
	kept, ok, err := pendingPair(ctx, file)
	if err != nil || !ok || removalPair(*m.r.s, kept) {
		return err
	}
	app := m.p
	app.Admin.Terminal, app.report = false, newAppReport()
	pl, adopted, err := app.readyPlan(ctx, m.paths, m.r.service, m.r.s, true)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRemovalService, err)
	}
	if adopted {
		return ErrRemovalBuildAgain
	}
	_, sent := app.publishKept(ctx, m.paths, m.r.service, m.r.s, pl, file, kept)
	var failed *uploadFailed
	switch {
	case errors.As(sent, &failed):
		return fmt.Errorf("%w: %w", ErrRemovalService, sent)
	case m.r.s.Head.Hash != m.r.head.Hash():
		return ErrRemovalBuildAgain
	}
	_, stays, err := pendingPair(ctx, file)
	switch {
	case err != nil:
		return err
	case stays && sent != nil:
		return fmt.Errorf("%w: %w", ErrRemovalKeptChange, sent)
	case stays:
		return ErrRemovalKeptChange
	}
	return nil
}

// removalPair reports whether kept is the removal's pair: the state holds the removal's record with signed drops, and kept's
// policy is the recorded policy by its hash.
func removalPair(s keys.State, kept changes.Change) bool {
	d := s.Recovery
	return s.Removal != nil && d != nil && d.Drops != nil && d.Drops.Signed && kept.Pair != nil && kept.Hash() == d.Drops.Hash
}
