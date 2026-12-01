package recovery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// Listing is 1 version of the policy chain as the re-vouch reads it: its hosts, and a time on this device's clock that
// bounds when the coordinator stored it.
type Listing struct {
	Version uint64
	Hosts   []string
	// Seen is the `iat`, in Unix seconds on this device's clock, of the read token whose follow carried the version,
	// taken from the token itself because a later clock read falls below it when the clock steps back. 0 is no time and
	// leaves out every host that the version dropped ([LeftDropUnseen]).
	Seen int64
}

func hostsOf(doc policydoc.Doc) []string {
	listed := make([]string, 0, doc.Hosts.Len())
	for e := range doc.Hosts.All() {
		listed = append(listed, e.Name)
	}
	return listed
}

type RevouchIn struct {
	// Head is the verified head that the change follows. Its admin keys are the ones that a kept document must verify
	// under, its tenant the one that the document must name, and its hosts the ones that are judged.
	Head     policydoc.Doc
	Verifier sigdoc.Verifier
	// Base is the version of the change's base ([Base.Version]), at or below the head's, and 0 when the change takes no base.
	Base uint64
	// Chain is the versions up to the head, oldest first and 1 version apart, whose last lists the head's hosts. Every
	// listing comes from a version verified to the head, because a listing that the coordinator made up could hide a drop.
	Chain []Listing
	// Kept are the documents that this device keeps, by host, from the records of hosts.json and from
	// [keys.State.HostKeyDocs], as they stand.
	Kept map[string]*hosts.KeptKeyDoc
	// NotNewer are the hosts whose own upload the coordinator refused with `NotNewer` and that no later answer cleared.
	NotNewer     []string
	DroppedHosts []string
	// KeptAdmins are the key lines of the admin keys that the change keeps. A document that one of them signed still counts
	// after the change and is left as it is.
	KeptAdmins []string
	// Room is the bytes that the change's request to the helper may still carry before the helper's floor of 16,777,216
	// bytes, as [HostKeyPairBytes] counts a document.
	Room int
	Now  time.Time
}

// LeftReason is why [Revouch] leaves out a host whose counting document the change stops counting.
type LeftReason string

const (
	// LeftNoKeptDoc is a host that this device keeps no document for, so it names the host rather than say nothing of one
	// that the change may cut off.
	LeftNoKeptDoc LeftReason = "no-kept-document"
	// LeftUnverified is a kept document that does not verify under the head's admin keys or is not the host's.
	LeftUnverified LeftReason = "unverified"
	// LeftNotNewer is a host whose own upload the coordinator refused with `NotNewer`.
	LeftNotNewer LeftReason = "not-newer"
	// LeftHistoryCut is a host whose latest listing, or the drop before it, the chain does not reach back to.
	LeftHistoryCut LeftReason = "history-cut"
	// LeftRelistedAfterBase is a host that a version after the base dropped and a later version listed again. A change
	// with no base counts every drop as after it.
	LeftRelistedAfterBase LeftReason = "relisted-after-base"
	// LeftRekeyedWithoutDrop is a document whose key a read took over another kept key with no drop of the host in the chain
	// after the replaced document was kept. Only the coordinator enforces that rule, so the new key may be one that a lost
	// admin key signed.
	LeftRekeyedWithoutDrop LeftReason = "rekeyed-without-drop"
	// LeftKeptBeforeListing is a document that this device did not upload and kept under a head before the head's latest
	// listing of the host, or under no recorded head.
	LeftKeptBeforeListing LeftReason = "kept-before-listing"
	// LeftOlderThanDrop is a document whose ts is not after the version that dropped the host before its latest listing by
	// more than [dropMargin], so it may be an earlier install's.
	LeftOlderThanDrop LeftReason = "older-than-drop"
	// LeftDropUnseen is a host whose dropping version has no [Listing.Seen], so nothing bounds when the drop was.
	LeftDropUnseen LeftReason = "drop-unseen"
	// LeftNotUploadedHere is a document that this device did not upload, in a change with no base.
	LeftNotUploadedHere LeftReason = "not-uploaded-here"
	// LeftPastFloor is a document that would take the request past the helper's floor, and every document after it.
	LeftPastFloor LeftReason = "past-floor"
)

// Copy is a host key document that the change carries: the kept document with the same `host`, `key` and `tenant` and a
// newer `ts`, still to be signed by an admin key that the change keeps.
type Copy struct {
	Doc hostreport.KeyDoc
	// Raw is Doc's canonical bytes, which are what is signed.
	Raw   []byte
	Added uint64
	// ListedAfterBase is the first version after the base that lists the host, when the base does not list it, and 0 when
	// the base lists it or the change takes no base.
	ListedAfterBase uint64
	UploadedHere    bool
}

type Left struct {
	Host string
	Why  LeftReason
}

// Revouches is what [Revouch] found, each list in the order of the host names.
type Revouches struct {
	Copies  []Copy
	Left    []Left
	Refused []string
}

// Refuse moves the copy of host to Refused, for a copy that the coordinator refused with `NotNewer`, which leaves the host
// out. It reports whether a copy of host was carried.
func (r *Revouches) Refuse(host string) bool {
	i := slices.IndexFunc(r.Copies, func(c Copy) bool { return c.Doc.Host == host })
	if i < 0 {
		return false
	}
	r.Copies = slices.Delete(r.Copies, i, i+1)
	r.Refused = append(r.Refused, host)
	slices.Sort(r.Refused)
	return true
}

// HostKeyPairBytes is what a host key document of raw adds to a `sign-publish` request: its preimage and its bytes, each with
// a length of 4 bytes.
func HostKeyPairBytes(raw []byte) int {
	return 8 + len(sshsig.Preimage(hostreport.NamespaceHostKey, raw)) + len(raw)
}

// Revouch copies, for a change that drops admin keys, the kept documents of the hosts whose counting document only dropped
// keys signed, and names each host that it leaves out, with why. It signs and sends nothing. A malformed chain or a base
// above the head is [policydoc.ErrInvalid], and a verification that does not run to a verdict, or ctx's end, is an error
// that a rerun can get past.
func Revouch(ctx context.Context, in RevouchIn) (Revouches, error) {
	if err := checkListings(in); err != nil {
		return Revouches{}, err
	}
	j := revouchJudge{in: in, chain: newHostChain(in.Chain), notNewer: nameSet(in.NotNewer), keeps: adminIDs(in.KeptAdmins)}
	var out Revouches
	room, stopped := in.Room, false
	dropped := nameSet(in.DroppedHosts)
	for _, host := range slices.Sorted(slices.Values(hostsOf(in.Head))) {
		if dropped[host] {
			continue
		}
		c, why, err := j.judge(ctx, host)
		switch {
		case err != nil:
			return Revouches{}, err
		case why != "":
			out.Left = append(out.Left, Left{Host: host, Why: why})
		case c == nil:
		case stopped || HostKeyPairBytes(c.Raw) > room:
			stopped = true
			out.Left = append(out.Left, Left{Host: host, Why: LeftPastFloor})
		default:
			room -= HostKeyPairBytes(c.Raw)
			out.Copies = append(out.Copies, *c)
		}
	}
	return out, nil
}

// checkListings refuses a chain of in that [Revouch] can't read as the versions up to in.Head, and a base above the head.
func checkListings(in RevouchIn) error {
	chain, head := in.Chain, in.Head.Version
	switch {
	case len(chain) == 0:
		return fmt.Errorf("recovery: there is no chain to judge the re-vouch on: %w", policydoc.ErrInvalid)
	case chain[len(chain)-1].Version != head:
		return fmt.Errorf("recovery: the chain of the re-vouch ends at version %d, not at the head's %d: %w", chain[len(chain)-1].Version, head, policydoc.ErrInvalid)
	case !maps.Equal(nameSet(chain[len(chain)-1].Hosts), nameSet(hostsOf(in.Head))):
		return fmt.Errorf("recovery: the last listing of the re-vouch's chain does not list the head's hosts: %w", policydoc.ErrInvalid)
	case in.Base > head:
		return fmt.Errorf("recovery: the re-vouch's base, version %d, is above the head's %d: %w", in.Base, head, policydoc.ErrInvalid)
	}
	for i, l := range chain[1:] {
		if l.Version != chain[i].Version+1 {
			return fmt.Errorf("recovery: version %d of the re-vouch's chain does not follow its version %d: %w", l.Version, chain[i].Version, policydoc.ErrInvalid)
		}
	}
	return nil
}

type revouchJudge struct {
	in       RevouchIn
	chain    hostChain
	notNewer map[string]bool
	// keeps are the identities of the admin keys that the change keeps ([adminIDs]), so that a key and its FIDO twin are 1
	// key.
	keeps map[string]bool
}

// judge is the answer of [Revouch] for host before the floor: nil and no reason when a kept admin key signed its kept
// document, a reason when it is left out, and a copy otherwise.
func (j revouchJudge) judge(ctx context.Context, host string) (*Copy, LeftReason, error) {
	// A floor with no document is what a host pinned with no report key keeps, and it holds no document to copy.
	kept := j.in.Kept[host]
	if kept == nil || kept.Doc == "" {
		return nil, LeftNoKeptDoc, nil
	}
	doc, keptSigned, err := j.verified(ctx, host, kept)
	switch {
	case err != nil && didNotRun(ctx, err):
		return nil, "", fmt.Errorf("recovery: the host key document that this device kept for %s could not be checked: %w", host, err)
	case err != nil:
		return nil, LeftUnverified, nil //nolint:nilerr // a kept document that the head does not vouch for is a host left out, not a failed check
	case keptSigned:
		return nil, "", nil
	}
	run, why := j.leftOut(host, kept, doc)
	if why != "" {
		return nil, why, nil
	}
	c, err := j.copyOf(kept, doc, run)
	return c, "", err
}

// verified is the kept document of host once it verifies under the head's admin keys for the head's tenant and host
// ([enrol.KeptKey]), and whether an admin key that the change keeps signed it.
func (j revouchJudge) verified(ctx context.Context, host string, kept *hosts.KeptKeyDoc) (hostreport.KeyDoc, bool, error) {
	if _, err := enrol.KeptKey(ctx, enrol.KeptTrust{Verifier: j.in.Verifier, Head: j.in.Head}, kept, host); err != nil {
		return hostreport.KeyDoc{}, false, err
	}
	doc, err := hostreport.DecodeKeyDoc([]byte(kept.Doc))
	if err != nil {
		return hostreport.KeyDoc{}, false, err
	}
	signed, err := sshsig.Signer([]byte(kept.Sig))
	if err != nil {
		return hostreport.KeyDoc{}, false, err
	}
	return doc, j.keeps[Key{Kind: Admin, Line: keyLine(signed)}.id()], nil
}

// leftOut is why the verified kept document doc of host is not copied, or "" when every rule but the floor's holds. An
// upload of this device's is still held to the drop's ts, since a device that enrolled an earlier install keeps that upload
// after another device drops and lists the host again.
func (j revouchJudge) leftOut(host string, kept *hosts.KeptKeyDoc, doc hostreport.KeyDoc) (hostRun, LeftReason) {
	if j.notNewer[host] {
		return hostRun{}, LeftNotNewer
	}
	run, ok := j.chain.runOf(host)
	switch {
	case !ok:
		return run, LeftHistoryCut
	case run.drop != 0 && run.drop > j.in.Base:
		return run, LeftRelistedAfterBase
	case kept.RekeyedAfter != 0 && run.drop <= kept.RekeyedAfter:
		return run, LeftRekeyedWithoutDrop
	case !kept.Uploaded && kept.HeadVersion < run.start:
		return run, LeftKeptBeforeListing
	case run.drop != 0 && run.dropSeen <= 0:
		return run, LeftDropUnseen
	case run.drop != 0 && !afterDrop(doc.TS, run.dropSeen):
		return run, LeftOlderThanDrop
	case j.in.Base == 0 && !kept.Uploaded:
		return run, LeftNotUploadedHere
	}
	return run, ""
}

// dropMargin is how far past the [Listing.Seen] of the version that dropped a host an earlier install's document can have its
// ts: [hostreport.ClockWindow] past the upload, plus less than [readauth.Life] from the store to Seen. [readauth.Skew] is
// added on top, which costs only an honest document signed within those 30 seconds.
const dropMargin = hostreport.ClockWindow + readauth.Life + readauth.Skew

// afterDrop reports whether ts is after seen, the [Listing.Seen] of the version that dropped a host, by more than
// [dropMargin]. seen is greater than 0 ([LeftDropUnseen]).
func afterDrop(ts uint64, seen int64) bool {
	return ts > uint64(seen)+uint64(dropMargin/time.Second) //nolint:gosec // G115: seen is greater than 0
}

// copyOf is the copy of doc with a ts of in.Now that is raised past the kept document's ts and floor when the clock is
// behind them, so that the coordinator takes it as newer.
func (j revouchJudge) copyOf(kept *hosts.KeptKeyDoc, doc hostreport.KeyDoc, run hostRun) (*Copy, error) {
	next := doc
	next.TS = max(uint64(j.in.Now.Unix()), max(doc.TS, kept.Floor)+1) //nolint:gosec // G115: a negative time wraps over the format's cap, which the decode refuses
	raw, err := canon.Encode(next)
	if err == nil {
		_, err = hostreport.DecodeKeyDoc(raw)
	}
	if err != nil {
		return nil, fmt.Errorf("recovery: the copy of the host key document of %s is not one that a reader accepts: %w", doc.Host, err)
	}
	c := &Copy{Doc: next, Raw: raw, Added: doc.TS, UploadedHere: kept.Uploaded}
	if j.in.Base != 0 && run.start > j.in.Base {
		c.ListedAfterBase = run.start
	}
	return c, nil
}

// didNotRun reports whether err says that a signature check did not run to a verdict, which is no answer about the document.
func didNotRun(ctx context.Context, err error) bool {
	return errors.Is(err, sshsig.ErrCannotVerify) || errors.Is(err, sshsig.ErrOpenSSHMissing) || errors.Is(err, sshsig.ErrOpenSSHUnsupported) || ctx.Err() != nil
}

// hostRun is a host's latest listing up to the head: the version that starts it, and the version that dropped the host before
// it with that version's [Listing.Seen], both 0 when no version before the run listed the host.
type hostRun struct {
	start, drop uint64
	dropSeen    int64
}

type hostChain struct {
	chain  []Listing
	listed []map[string]bool
}

// newHostChain builds a set only for each listing that does not share its slice of hosts with the one before, so the sets
// cost what maxListed bounds and not a set for each of up to [MaxSteps] versions.
func newHostChain(chain []Listing) hostChain {
	h := hostChain{chain: chain, listed: make([]map[string]bool, len(chain))}
	var set map[string]bool
	var hosts []string
	for i, l := range chain {
		if set == nil || !sameSlice(l.Hosts, hosts) {
			set = nameSet(l.Hosts)
		}
		h.listed[i], hosts = set, l.Hosts
	}
	return h
}

// sameSlice reports whether a and b are 1 slice: of the same length over the same array, or both empty.
func sameSlice(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// runOf is the latest listing of host, which the head lists, and false when the chain does not show where it starts or what
// came before it: a chain that starts above version 1 with host listed, or unlisted, from its first version.
func (h hostChain) runOf(host string) (hostRun, bool) {
	i := len(h.chain) - 1
	for i > 0 && h.listed[i-1][host] {
		i--
	}
	run := hostRun{start: h.chain[i].Version}
	if i == 0 {
		return run, h.chain[0].Version == 1
	}
	gap := i - 1
	for gap > 0 && !h.listed[gap-1][host] {
		gap--
	}
	if gap == 0 {
		return run, h.chain[0].Version == 1
	}
	run.drop, run.dropSeen = h.chain[gap].Version, h.chain[gap].Seen
	return run, true
}

func nameSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}
