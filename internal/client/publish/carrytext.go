package publish

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// keepFunc is the owner's choice of what the carry signs again, true only for an item that the plan carries.
type keepFunc = func(id string, retire bool, index int) bool

// keptItem is what the owner's records keep of 1 item: kept is that they sign its target again on every server of its
// verdict's CarryOn, and tenant that a record of tenant scope among them signs it.
type keptItem struct{ kept, tenant bool }

// atTenant reports whether k keeps an item of rec whose verdict is v at the tenant's scope, the only keep that also reaches
// every server enrolled later. Server pairs that keep it on each server keep it on no server enrolled later.
func (k keptItem) atTenant(rec bundle.DroppedRecord, v bundle.Verdict) bool {
	return k.kept && k.tenant && rec.Scope == names.ScopeTenant && rec.CoversScope(v.CarryOn)
}

// itemKeep is what the owner's records keep of the entry or the retire at index of the listed record id. It keeps nothing of
// an item that the plan does not carry.
type itemKeep = func(id string, retire bool, index int) keptItem

// headlinesOf is the [headliner] of every entry of plan that acted under head and lapses, on its verdict's LapsesOn servers less those that keep covers. The
// words are fixed so that every device shows the owner the same text, and an error is an entry that can't be named, after which nothing is shown.
func headlinesOf(head policydoc.Doc, naming carryNames, change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep) (*headliner, error) {
	h := &headliner{signed: newDroppedSigners(head, change, signers), keep: keep, naming: naming, entries: map[bundle.Target]bool{}, servers: map[string]bool{}}
	h.judged, h.unjudged = planServers(plan)
	for _, rec := range plan.Records {
		before := len(h.headlines)
		for i, e := range rec.Entries {
			if err := h.entry(rec, i, e); err != nil {
				return nil, err
			}
		}
		if len(h.headlines) > before {
			h.noteRecord(rec)
		}
	}
	return h, nil
}

type carryText struct {
	lead []string
	// listing are the lines that list or count each record with its case, entries and retires, and then the notes. They come
	// after the policy's own lines, so that the policy's difference does not scroll away behind a listing that grows with the
	// records.
	listing []string
	kept    string
	short   bool
}

func (t carryText) tail() []string {
	if t.kept == "" {
		return t.listing
	}
	return append(slices.Clone(t.listing), t.kept)
}

// description is a description of the change in parts. Its size counts the headline and record lines in UTF-8 with 1 LF
// ending each line, and leaves out the floor's headline, the count of what is kept and the notes.
type description struct {
	narrowing string
	floor     string
	headlines []string
	kept      string
	records   []string
	notes     []string
}

func (d description) size() int {
	return keys.DescriptionBytes(d.headlines) + keys.DescriptionBytes(d.records)
}

func (d description) text() carryText {
	var lead []string
	for _, l := range []string{d.narrowing, d.floor} {
		if l != "" {
			lead = append(lead, l)
		}
	}
	lead = append(lead, d.headlines...)
	return carryText{lead: lead, listing: slices.Concat(d.records, d.notes), kept: d.kept}
}

// carryNames names an entry by head and by its record's place among the records of the `sign-publish` request, the order in
// which the helper's decoder numbers them, so that both write 1 text.
type carryNames struct {
	namer  entryNamer
	places map[string]int
}

func (c *carry) names(head policydoc.Doc) (carryNames, error) {
	ids := c.requestedIDs()
	places := make(map[string]int, len(ids))
	var targets []bundle.Target
	for at, id := range ids {
		places[id] = at
		if d := c.plan.Find(id); d != nil {
			for _, e := range d.Entries {
				targets = append(targets, e.Target)
			}
			continue
		}
		rev, err := readNamed(c.entries[id].GetObject())
		if err != nil {
			return carryNames{}, fmt.Errorf("nothing was signed, because the record %s can't be read: %w", id, err)
		}
		for _, t := range rev.Add.All() {
			targets = append(targets, t)
		}
	}
	namer, err := newEntryNamer(&head, targets)
	if err != nil {
		return carryNames{}, fmt.Errorf("nothing was signed, because an entry can't be named: %w", err)
	}
	return carryNames{namer: namer, places: places}, nil
}

func (n carryNames) words(id string, i int, t bundle.Target) (who, what string, err error) {
	at, ok := n.places[id]
	if !ok {
		return "", "", fmt.Errorf("the record %s is not one of the request's", id)
	}
	return n.namer.words(t, entryPlace{record: at, entry: i})
}

// text is the [carryText] of the carry, and none for a nil carry; an error ends the publish before any line is shown. A change that carries
// nothing and whose full description passes [carry.mostLines] is described short ([carry.short]). One that carries anything is described in full
// at any size, because the owner approves each thing that it carries.
func (c *carry) text(head policydoc.Doc) (carryText, error) {
	if c == nil {
		return carryText{}, nil
	}
	keep, err := c.targetKeep()
	if err != nil {
		return carryText{}, err
	}
	pairs, err := readPairs(c.pairs)
	if err != nil {
		return carryText{}, err
	}
	signers := make(map[string][]ssh.PublicKey, len(c.records))
	for _, rec := range c.records {
		signers[rec.ID] = rec.Signers
	}
	naming, err := c.names(head)
	if err != nil {
		return carryText{}, err
	}
	retires, err := c.retireHeadlines(naming, keep)
	if err != nil {
		return carryText{}, err
	}
	h, err := headlinesOf(head, naming, c.change, c.plan, signers, keep)
	if err != nil {
		return carryText{}, err
	}
	full := description{headlines: slices.Concat(h.lines(len(h.headlines) > maxHeadlines), retires), kept: keptCount(head, c.change, c.plan, signers, keep, c.agents), notes: c.notes(pairs)}
	if c.size(pairs) > signer.MaxAfterPair {
		full.floor = floodHeadline
	}
	if c.dropsNarrowing() {
		full.narrowing = narrowingHeadline
	}
	if full.records, err = c.listing(naming, keep); err != nil {
		return carryText{}, err
	}
	if len(pairs) > 0 || full.size() <= c.mostLines() {
		return full.text(), nil
	}
	text := c.short(head, h, retires, full, keep).text()
	text.short = true
	return text, nil
}

func (c *carry) mostLines() int { return cmp.Or(c.maxLines, keys.MaxLinesBytes) }

// short is the description of a change that carries nothing and whose full description passes [carry.mostLines]; the lead and
// the listing keep their places, so the policy's lines stay between them. Without the headlines its size is under 8 KiB, far
// below the size that it is shortened at.
func (c *carry) short(head policydoc.Doc, h *headliner, retires []string, full description, keep itemKeep) description {
	short := description{narrowing: full.narrowing, floor: full.floor, notes: full.notes}
	if len(h.headlines) > 0 {
		short.headlines = []string{h.count()}
	}
	signed := newDroppedSigners(head, c.change, h.signed.signers)
	for _, rec := range c.plan.Records {
		signed.note(rec)
	}
	short.records = []string{strconv.Itoa(len(c.plan.Records)) + " records that " + signed.String() + " signed are not listed, and " +
		strconv.Itoa(c.stoppingRetires(keep)) + " of their retires stop acting when this takes effect."}
	for _, kase := range slices.Sorted(maps.Keys(caseText)) {
		if slices.ContainsFunc(c.plan.Records, func(r bundle.DroppedRecord) bool { return r.Case == kase }) {
			short.records = append(short.records, "A dropped key's record"+caseText[kase])
		}
	}
	headlined := short
	headlined.headlines = slices.Concat(short.headlines, h.lines(false), retires)
	if headlined.size() <= c.mostLines() {
		return headlined
	}
	return short
}

const narrowingHeadline = "The narrowing key's revocations are dropped unless you keep them, because the coordination service signed them and you never read them, so your signature goes on them only if you choose, and they lapse as the lines below say."

const floodHeadline = "This change carries more than 16,777,216 bytes after the policy, besides the narrowing key's records and their copies, so a dropped key may have flooded its records: drop the carried entries and retires of every dropped key but the narrowing key in 1 step, and re-issue what you want of them in owner records of your own."

// size is the bytes after the pair of the `sign-publish` request of this change, each chunk with its 4-byte length. It leaves
// out the narrowing key's records, because their honest carry passes the floor on its own and a headline would tell the owner
// to drop what the owner must keep.
func (c *carry) size(pairs []bundle.Revocation) int {
	narrowing := narrowingTargets(c.plan)
	n := c.rest
	for _, r := range c.requested() {
		if r.Namespace != bundle.NamespaceRevokeNarrowing {
			n += framedEntryBytes(c.entries[r.ID])
		}
	}
	for i, rev := range pairs {
		if !carriesOnly(rev, narrowing) {
			n += pairBytes(bundle.NamespaceRevokeOwner, c.pairs[i])
		}
	}
	return n
}

// requestRest is the bytes after the pair of a `sign-publish` request that are not the dropped keys' records, counting 1 host
// key document of the largest size. A certificate is measured with a signature as long as ca makes, because the CA key's type
// sets that length.
func requestRest(docs []policy.HostGrants, certs []*ssh.Certificate, ca ssh.PublicKey) (int, error) {
	n := 8 + len(sshsig.Preimage(hostreport.NamespaceHostKey, nil)) + hostreport.MaxKeyDoc
	for _, g := range docs {
		n += pairBytes(bundle.NamespaceGrants, g.Raw)
	}
	for _, cert := range certs {
		signed := *cert
		if err := signed.SignCert(bytes.NewReader(make([]byte, 32)), placeholderSigner{ca}); err != nil {
			return 0, fmt.Errorf("the host certificate of %s can't be sized: %w", signed.KeyId, err)
		}
		n += signer.HostCertMember(len(signed.Marshal()))
	}
	return n, nil
}

// placeholderSigner is a CA that signs nothing and answers each request with [placeholderSignature], so that a certificate
// it signs is at least as long as one that its key signs.
type placeholderSigner struct{ ca ssh.PublicKey }

func (s placeholderSigner) PublicKey() ssh.PublicKey { return s.ca }

func (s placeholderSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return placeholderSignature(s.ca)
}

// placeholderSignature is a signature of zeros as long as the longest that ca makes for each key type that [names.KeyType]
// takes. An error is a type that it can't size.
func placeholderSignature(ca ssh.PublicKey) (*ssh.Signature, error) {
	format, blob, rest := ca.Type(), 0, 0
	switch ca.Type() {
	case ssh.KeyAlgoED25519:
		blob = ed25519.SignatureSize
	case ssh.KeyAlgoSKED25519:
		blob, rest = ed25519.SignatureSize, skFlagsAndCounter
	case ssh.KeyAlgoECDSA256:
		blob = ecdsaBlob(256)
	case ssh.KeyAlgoSKECDSA256:
		blob, rest = ecdsaBlob(256), skFlagsAndCounter
	case ssh.KeyAlgoECDSA384:
		blob = ecdsaBlob(384)
	case ssh.KeyAlgoECDSA521:
		blob = ecdsaBlob(521)
	case ssh.KeyAlgoRSA:
		key, ok := ca.(ssh.CryptoPublicKey)
		if !ok {
			return nil, fmt.Errorf("the RSA key %s can't be read", ssh.FingerprintSHA256(ca))
		}
		rsaKey, ok := key.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("the RSA key %s can't be read", ssh.FingerprintSHA256(ca))
		}
		format, blob = ssh.KeyAlgoRSASHA512, rsaKey.Size()
	default:
		return nil, fmt.Errorf("the key type %s signs no host certificate here", ca.Type())
	}
	return &ssh.Signature{Format: format, Blob: make([]byte, blob), Rest: make([]byte, rest)}, nil
}

const skFlagsAndCounter = 1 + 4

// ecdsaBlob is the longest blob of an ECDSA signature on a curve of bits: r and s as mpints, each with a 4-byte length and
// at most the curve's whole bytes and 1 more.
func ecdsaBlob(bits int) int { return 2 * (4 + bits/8 + 1) }

func narrowingTargets(plan bundle.Plan) map[bundle.Target]bool {
	only := map[bundle.Target]bool{}
	for _, rec := range plan.Records {
		for _, e := range rec.Entries {
			prev, seen := only[e.Target]
			only[e.Target] = rec.Role == "narrowing" && (!seen || prev)
		}
	}
	return only
}

func carriesOnly(rev bundle.Revocation, targets map[bundle.Target]bool) bool {
	if rev.Add.Len() == 0 {
		return false
	}
	for _, t := range rev.Add.All() {
		if !targets[t] {
			return false
		}
	}
	return true
}

func framedEntryBytes(e *commonv1.Entry) int {
	return entryBytes(e) + 4 + 4 + 4*len(e.GetSigs())
}

func pairBytes(ns string, raw []byte) int {
	return 8 + len(sshsig.Preimage(ns, raw)) + len(raw)
}

// readPairs are the owner records that raw holds. An error is a record that the tool built wrongly, which ends the publish.
func readPairs(raw [][]byte) ([]bundle.Revocation, error) {
	revs := make([]bundle.Revocation, len(raw))
	for i, r := range raw {
		draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, r)
		if err != nil {
			return nil, fmt.Errorf("nothing was signed, because record %d of the carry can't be read: %w", i, err)
		}
		revs[i], _ = draft.DraftRevocation()
	}
	return revs, nil
}

// keptCount is the sentence that counts what the owner's records keep of each dropped key's records and what lapses, as in "It
// keeps 412 revocations of laptop, 3 lapse." An item that gives access back anywhere lapses even where it is kept elsewhere, so
// the count never says less than the headlines.
func keptCount(head policydoc.Doc, change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep, agents []string) string {
	kept, lapsing := make([]int, len(change.Dropped)), make([]int, len(change.Dropped))
	for _, rec := range plan.Records {
		at := slices.IndexFunc(change.Dropped, func(d bundle.DroppedKey) bool {
			return d.Role == rec.Role && slices.ContainsFunc(signers[rec.ID], func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), d.Key.Marshal()) })
		})
		if at < 0 {
			continue
		}
		count := func(k keptItem, lapse bool) {
			if k.kept && !lapse {
				kept[at]++
			} else {
				lapsing[at]++
			}
		}
		for i, e := range rec.Entries {
			if !e.Counts {
				continue
			}
			k := keep(rec.ID, false, i)
			stops, later := lapses(rec, e.Verdict, k)
			count(k, len(stops) > 0 || later || len(rec.Unjudged) > 0)
		}
		for i, r := range rec.Retires {
			k := keep(rec.ID, true, i)
			stops, later := lapses(rec, r.Verdict, k)
			count(k, len(stops) > 0 || later)
		}
	}
	var clauses []string
	for i, d := range change.Dropped {
		if kept[i]+lapsing[i] > 0 {
			clauses = append(clauses, "keeps "+revocationCount(kept[i])+" of "+keyNameOf(&head, d.Key)+", "+strconv.Itoa(lapsing[i])+lapseVerb(lapsing[i]))
		}
	}
	body := strings.Join(clauses, "; it ")
	if len(agents) > 0 {
		noun := "agents"
		if len(agents) == 1 {
			noun = "agent"
		}
		ends := "ends the certificates of the removed keys of " + strconv.Itoa(len(agents)) + " " + noun + " (" + strings.Join(agents, ", ") + ")"
		if body != "" {
			body += " and "
		}
		body += ends
	}
	if body == "" {
		return ""
	}
	return "It " + body + "."
}

func lapseVerb(n int) string {
	if n == 1 {
		return " lapses"
	}
	return " lapse"
}

type headliner struct {
	signed           droppedSigners
	keep             itemKeep
	naming           carryNames
	judged, unjudged []string

	headlines []string
	entries   map[bundle.Target]bool
	servers   map[string]bool
	later     bool
	belowNeed bool
}

type droppedSigners struct {
	head    policydoc.Doc
	dropped bundle.DroppedKeys
	signers map[string][]ssh.PublicKey
	keys    []ssh.PublicKey
}

func newDroppedSigners(head policydoc.Doc, change bundle.CarryChange, signers map[string][]ssh.PublicKey) droppedSigners {
	return droppedSigners{head: head, dropped: bundle.NewDroppedKeys(change.Dropped), signers: signers}
}

func (d *droppedSigners) note(rec bundle.DroppedRecord) {
	for _, s := range d.signers[rec.ID] {
		seen := slices.ContainsFunc(d.keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), s.Marshal()) })
		if !seen && d.dropped.Signed(rec.Role, []ssh.PublicKey{s}) {
			d.keys = append(d.keys, s)
		}
	}
}

func (d droppedSigners) String() string {
	named := make([]string, len(d.keys))
	for i, k := range d.keys {
		named[i] = keyNameOf(&d.head, k)
	}
	return strings.Join(named, " or ")
}

func (h *headliner) entry(rec bundle.DroppedRecord, i int, e bundle.EntryVerdict) error {
	if !e.Counts {
		return nil
	}
	who, what, err := h.naming.words(rec.ID, i, e.Target)
	if err != nil {
		return fmt.Errorf("the entry %d of the record %s can't be named, so nothing was signed: %w", i, rec.ID, err)
	}
	if stops, later := lapses(rec, e.Verdict, h.keep(rec.ID, false, i)); len(stops) > 0 || later {
		reach := serverReach{named: stops, later: later, judged: rec.Judged, unjudged: rec.Unjudged, complement: true}
		h.add(regainsHeadline(who, what, serversText(reach)), e.Target, stops, later)
	}
	if len(rec.Unjudged) > 0 {
		h.add(who+" may regain "+what+" on "+serversText(serverReach{named: rec.Unjudged}), e.Target, rec.Unjudged, false)
	}
	return nil
}

// regainsHeadline is the headline of an entry that lapses. Every device writes it as the same text, so the headlines of a
// publish and the lines of a refused record read alike.
func regainsHeadline(who, what, where string) string {
	return who + " regains " + what + " on " + where + " when this takes effect"
}

func (h *headliner) add(headline string, entry bundle.Target, servers []string, later bool) {
	h.headlines = append(h.headlines, headline)
	h.entries[entry] = true
	for _, s := range servers {
		h.servers[s] = true
	}
	h.later = h.later || later
}

func (h *headliner) noteRecord(rec bundle.DroppedRecord) {
	h.belowNeed = h.belowNeed || rec.Case == bundle.CaseBelowNeed
	h.signed.note(rec)
}

func (h *headliner) lines(counted bool) []string {
	if len(h.headlines) == 0 {
		return nil
	}
	joined := strings.Join(h.headlines, "; ") + "."
	if !counted {
		return []string{joined}
	}
	return []string{h.count(), joined}
}

func (h *headliner) count() string {
	only := " revocations that only "
	if h.belowNeed {
		only = " revocations that "
	}
	reach := serverReach{named: slices.Sorted(maps.Keys(h.servers)), later: h.later, judged: h.judged, unjudged: h.unjudged}
	return strconv.Itoa(len(h.headlines)) + only + h.signed.String() + " signed stop when this takes effect" + givingBack(len(h.entries), reach) + "."
}

// lapses applies the plan's facts with no rule of its own: an entry stops on its LapsesOn servers less those that the owner's
// records sign it again on. An entry that acted at tenant scope and is not kept at the tenant's scope also stops on servers
// enrolled later when it lapses on any judged server.
func lapses(rec bundle.DroppedRecord, v bundle.Verdict, k keptItem) (servers []string, later bool) {
	later = rec.Scope == names.ScopeTenant && len(v.ActedOn) > 0 && !k.atTenant(rec, v) && v.LapsesSomewhere
	if !k.kept {
		return v.LapsesOn, later
	}
	return slices.DeleteFunc(slices.Clone(v.LapsesOn), func(s string) bool { return slices.Contains(v.CarryOn, s) }), later
}

func planServers(plan bundle.Plan) (judged, unjudged []string) {
	seenJudged, seenUnjudged := map[string]bool{}, map[string]bool{}
	for _, rec := range plan.Records {
		for _, s := range rec.Judged {
			seenJudged[s] = true
		}
		for _, s := range rec.Unjudged {
			seenUnjudged[s] = true
		}
	}
	for s := range seenJudged {
		delete(seenUnjudged, s)
	}
	return slices.Sorted(maps.Keys(seenJudged)), slices.Sorted(maps.Keys(seenUnjudged))
}
