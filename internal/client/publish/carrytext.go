package publish

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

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

// carryHeadlines are the lines that lead the description of a change that drops a key that signs records. The words are the
// decoder's for the same input, so that every device shows the owner the same text.
func carryHeadlines(change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep) ([]string, error) {
	h := headliner{dropped: bundle.NewDroppedKeys(change.Dropped), signers: signers, keep: keep, who: map[string]bool{}, servers: map[string]bool{}}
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
	return h.lines(), nil
}

type carryText struct {
	lead []string
	// listing are the lines that list each record with its case, entries and retires. They come after the policy's own lines,
	// so that the policy's difference does not scroll away behind a listing that grows with the records.
	listing []string
}

// text is the [carryText] of the carry, and none for a nil carry; an error ends the publish before any line is shown. An item
// is headlined unless a signed record carries its target, and while the keep is off ([Publisher.keepsCarry]) every lapse is
// headlined.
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
	retires, err := c.retireHeadlines(keep)
	if err != nil {
		return carryText{}, err
	}
	lead, err := carryLead(head, c.change, c.plan, signers, keep, retires, c.size(pairs))
	if err != nil {
		return carryText{}, err
	}
	listing, err := c.listing(keep, pairs)
	return carryText{lead: lead, listing: listing}, err
}

// carryLead are the lines that lead the change, in order: the floor's headline when size passes the floor, then the
// [carryHeadlines], then retires, then the count of what the owner's records keep and what lapses. The decoder leads the
// approval of a helper with the same lines.
func carryLead(head policydoc.Doc, change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep, retires []string, size int) ([]string, error) {
	lines, err := carryHeadlines(change, plan, signers, keep)
	if err != nil {
		return nil, err
	}
	lines = append(lines, retires...)
	if size > signer.MaxAfterPair {
		lines = slices.Insert(lines, 0, floodHeadline)
	}
	if count := keptCount(head, change, plan, signers, keep); count != "" {
		lines = append(lines, count)
	}
	return lines, nil
}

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

// keptCount is the sentence that counts what the owner's records keep and what lapses, as in "It keeps 412 revocations of laptop,
// 3 lapse." An item that gives access back lapses even where the owner's records keep it elsewhere, so that the count never says
// less than the headlines.
func keptCount(head policydoc.Doc, change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep) string {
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
			clauses = append(clauses, "keeps "+revocationCount(kept[i])+" of "+droppedName(head, d)+", "+strconv.Itoa(lapsing[i])+lapseVerb(lapsing[i]))
		}
	}
	if len(clauses) == 0 {
		return ""
	}
	return "It " + strings.Join(clauses, "; it ") + "."
}

func lapseVerb(n int) string {
	if n == 1 {
		return " lapses"
	}
	return " lapse"
}

func droppedName(head policydoc.Doc, d bundle.DroppedKey) string {
	same := func(line string) bool {
		k, err := names.KeyLine(line)
		return err == nil && bytes.Equal(k.Marshal(), d.Key.Marshal())
	}
	switch d.Role {
	case "owner":
		for _, k := range head.AdminKeys.All() {
			if same(k.Key) {
				return k.Label
			}
		}
	case "agent":
		for _, k := range head.ReadKeys.All() {
			if same(k.Key) {
				return k.Device
			}
		}
	}
	return "the narrowing key"
}

type headliner struct {
	dropped          bundle.DroppedKeys
	signers          map[string][]ssh.PublicKey
	keep             itemKeep
	judged, unjudged []string

	headlines    []string
	who, servers map[string]bool
	later        bool
	keys         []string
	belowNeed    bool
}

func (h *headliner) entry(rec bundle.DroppedRecord, i int, e bundle.EntryVerdict) error {
	if !e.Counts {
		return nil
	}
	who, what, err := entryWords(e.Target)
	if err != nil {
		return fmt.Errorf("the entry %d of the record %s can't be named, so nothing was signed: %w", i, rec.ID, err)
	}
	if stops, later := lapses(rec, e.Verdict, h.keep(rec.ID, false, i)); len(stops) > 0 || later {
		reach := serverReach{named: stops, later: later, judged: rec.Judged, unjudged: rec.Unjudged, complement: true}
		h.add(regainsHeadline(who, what, serversText(reach)), who, stops, later)
	}
	if len(rec.Unjudged) > 0 {
		h.add(who+" may regain "+what+" on "+serversText(serverReach{named: rec.Unjudged}), who, rec.Unjudged, false)
	}
	return nil
}

// regainsHeadline is the headline of an entry that lapses. Every device writes it as the same text, so the headlines of a
// publish and the lines of a refused record read alike.
func regainsHeadline(who, what, where string) string {
	return who + " regains " + what + " on " + where + " when this takes effect"
}

func (h *headliner) add(headline, who string, servers []string, later bool) {
	h.headlines = append(h.headlines, headline)
	h.who[who] = true
	for _, s := range servers {
		h.servers[s] = true
	}
	h.later = h.later || later
}

func (h *headliner) noteRecord(rec bundle.DroppedRecord) {
	h.belowNeed = h.belowNeed || rec.Case == bundle.CaseBelowNeed
	for _, s := range h.signers[rec.ID] {
		if h.dropped.Signed(rec.Role, []ssh.PublicKey{s}) {
			if fp := ssh.FingerprintSHA256(s); !slices.Contains(h.keys, fp) {
				h.keys = append(h.keys, fp)
			}
		}
	}
}

func (h *headliner) lines() []string {
	if len(h.headlines) == 0 {
		return nil
	}
	joined := strings.Join(h.headlines, "; ") + "."
	if len(h.headlines) <= maxHeadlines {
		return []string{joined}
	}
	only := " revocations that only "
	if h.belowNeed {
		only = " revocations that "
	}
	reach := serverReach{named: slices.Sorted(maps.Keys(h.servers)), later: h.later, judged: h.judged, unjudged: h.unjudged}
	count := strconv.Itoa(len(h.headlines)) + only + strings.Join(h.keys, " or ") + " signed stop when this takes effect" + givingBack(len(h.who), reach) + "."
	return []string{count, joined}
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
