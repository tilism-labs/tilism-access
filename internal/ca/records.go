package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// RecordPages is the coordinator's CAService.GetRecords with its response check applied. It returns the tenant's
// records whose IDs are above after, in ascending ID order, or the first page for an after of "", and an empty page is
// the end of the list.
type RecordPages interface {
	GetRecords(ctx context.Context, after string) ([]*commonv1.Entry, error)
}

var (
	// ErrNoRecords is check 6 with no record set to judge by: none was read, or the last was read under another head,
	// more than [maxSetAge] before the clock, or after it.
	ErrNoRecords = errors.New("ca: no revocation records to judge by")
	// ErrRecordOrder is a pass in which a record's ID is not above the one before it.
	ErrRecordOrder = errors.New("ca: the records are out of order")
	ErrRecordTotal = errors.New("ca: the records pass the host's total")
)

const (
	// maxSetAge is the oldest record set that check 6 judges by, and refreshAge the age from which check 6 reads another
	// first, so that a failing or slow pass leaves 90 seconds to read one before asks wait.
	maxSetAge  = 120 * time.Second
	refreshAge = 30 * time.Second
	// retryAfter is how long after a failed pass no other starts, so that a failing coordinator cannot turn each ask of a
	// batch into a full download while the judge holds its lock.
	retryAfter  = 5 * time.Second
	passTimeout = 20 * time.Second
	// markAhead is how far past an ask's ts the mark may rise, as a host's may rise 10 minutes past its latest sync
	// proof. An ask that check 5 accepts has a ts at most 300 seconds behind the clock, so a right clock raises the mark
	// to itself.
	markAhead = 10 * time.Minute
	// maxPassRecords and maxPassBytes are the host total, which bounds a pass over the tenant's whole store so that a
	// coordinator that pages without end stops the pass and not the CA.
	maxPassRecords = 250_000
	maxPassBytes   = 256 << 20
)

// Records is check 6's source: the tenant's revocation records as the CA admits them by the head, read by a full pass of
// GetRecords. [Records.Revoked] answers [Revocations] from the last pass, and Records is safe for concurrent use.
type Records struct {
	pages          RecordPages
	verifier       sigdoc.Verifier
	log            *slog.Logger
	obs            Observer
	records, bytes int
	timeout        time.Duration

	// refresh serialises the passes, and guards signers, the records verified so far, by ID.
	refresh sync.Mutex
	signers map[string]signed

	// mu guards set, mark (the high-water mark of the time) and failed.
	mu     sync.Mutex
	set    *recordSet
	mark   time.Time
	failed passFailure
}

type passFailure struct {
	at  time.Time
	err error
}

type recordSet struct {
	doc    policydoc.Doc
	at     time.Time
	recs   []bundle.Record
	byHost map[string]bundle.Revoked
}

// signed is a record whose signatures verified, with the SHA-256 of its signatures and of the keys of every namespace its
// verification tried (see [recordCandidates]). A pass reuses it for the same ID only while both are the same.
type signed struct {
	sigs, keys [sha256.Size]byte
	parsed     bundle.Parsed
}

// Pass is what 1 pass read: the number of records that the head admitted, and of the ones that it ignored, in total and by
// [IgnoreReason].
type Pass struct {
	Admitted, Ignored int
	IgnoredBy         map[IgnoreReason]int
}

type IgnoreReason int

const (
	IgnoredUnsigned IgnoreReason = iota + 1
	IgnoredUnparsed
	IgnoredNotAdmitted
)

func (r IgnoreReason) String() string {
	switch r {
	case IgnoredUnsigned:
		return "unsigned"
	case IgnoredUnparsed:
		return "unparsed"
	case IgnoredNotAdmitted:
		return "not_admitted"
	}
	return "unknown"
}

func (p *Pass) ignore(why IgnoreReason) {
	if p.IgnoredBy == nil {
		p.IgnoredBy = map[IgnoreReason]int{}
	}
	p.Ignored++
	p.IgnoredBy[why]++
}

// NewRecords reads its passes from pages and verifies the records with v, which must be the dual verifier or a gate
// around it.
func NewRecords(pages RecordPages, v sigdoc.Verifier, log *slog.Logger) *Records {
	return &Records{pages: pages, verifier: v, log: log, obs: NopObserver{}, records: maxPassRecords, bytes: maxPassBytes, timeout: passTimeout}
}

// WithObserver makes r report each pass to o, and returns r. Call it before r is used.
func (r *Records) WithObserver(o Observer) *Records {
	r.obs = observerOr(o)
	return r
}

// due reports whether a pass should be read before an ask is judged under d at now: there is none, or the last was read
// under another head, more than 30 seconds before now, or after it. While the last pass failed less than 5 seconds
// before now, due is false and held is that pass's error. A clock that stepped back since the failure holds nothing
// off.
func (r *Records) due(d policydoc.Doc, now time.Time) (due bool, held error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.set.judges(d, now, refreshAge) == nil {
		return false, nil
	}
	if since := now.Sub(r.failed.at); r.failed.err != nil && since >= 0 && since < retryAfter {
		return false, r.failed.err
	}
	return true, nil
}

// update reads a pass under d at now when the last one is due. A failed pass is logged and returned and leaves the old
// set, which still judges until it is 120 seconds old, and for 5 seconds after it no pass starts and its error is
// returned.
func (r *Records) update(ctx context.Context, d policydoc.Doc, now time.Time) error {
	due, held := r.due(d, now)
	if !due {
		return held
	}
	pass, err := r.read(ctx, d, now)
	r.obs.RecordPass(pass, err)
	r.mu.Lock()
	r.failed = passFailure{}
	if err != nil {
		r.failed = passFailure{at: now, err: err}
	}
	r.mu.Unlock()
	if err != nil {
		r.log.WarnContext(ctx, "ca: a pass of the revocation records failed", "policy_version", d.Version, "err", err)
		return err
	}
	r.log.InfoContext(ctx, "ca: read the revocation records", "policy_version", d.Version, "admitted", pass.Admitted, "ignored", pass.Ignored)
	return nil
}

// read admits every record of GetRecords under d at now in a full pass, because record IDs are hashes and a kept cursor
// would miss a new record whose ID sorts lower. It runs under its own [passTimeout], so a coordinator that holds a page
// open cannot stop the judge.
func (r *Records) read(ctx context.Context, d policydoc.Doc, now time.Time) (Pass, error) {
	r.refresh.Lock()
	defer r.refresh.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.timeout)
	defer cancel()
	signers := make(map[string]signed, len(r.signers))
	recs, pass, err := r.scan(ctx, d, signers)
	if err != nil {
		r.keep(signers)
		return Pass{}, err
	}
	r.signers = signers
	pass.Admitted = len(recs)
	r.mu.Lock()
	r.set = &recordSet{doc: d, at: now, recs: recs, byHost: map[string]bundle.Revoked{}}
	r.mu.Unlock()
	return pass, nil
}

// keep adds the verifications of a failed pass to r.signers and holds it to the records a pass may read, so that failed
// passes over other records do not grow it. The caller holds r.refresh.
func (r *Records) keep(signers map[string]signed) {
	if r.signers == nil {
		r.signers = signers
		return
	}
	maps.Copy(r.signers, signers)
	if len(r.signers) > r.records {
		r.signers = signers
	}
}

// scan adds each record that verified to signers, also when the pass fails after it. The caller holds r.refresh.
func (r *Records) scan(ctx context.Context, d policydoc.Doc, signers map[string]signed) ([]bundle.Record, Pass, error) {
	cands, keys := recordCandidates(d)
	var (
		pass  Pass
		recs  []bundle.Record
		after string
		size  int
	)
	for n := 0; ; {
		page, err := r.pages.GetRecords(ctx, after)
		if err != nil {
			return nil, Pass{}, fmt.Errorf("ca: the records after %q: %w", after, err)
		}
		if len(page) == 0 {
			break
		}
		for _, e := range page {
			id := bundle.RecordID(e.GetObject())
			if id <= after {
				return nil, Pass{}, fmt.Errorf("%w: %s follows %s", ErrRecordOrder, id, after)
			}
			after = id
			n, size = n+1, size+entrySize(e)
			if n > r.records || size > r.bytes {
				return nil, Pass{}, fmt.Errorf("%w: more than %d records or %d bytes", ErrRecordTotal, r.records, r.bytes)
			}
			s, why, err := r.verify(ctx, cands, keys, id, e)
			if err != nil {
				return nil, Pass{}, fmt.Errorf("ca: verify record %s: %w", id, err)
			}
			if why != 0 {
				pass.ignore(why)
				continue
			}
			signers[id] = s
			rec, err := policydoc.CheckPolicyRecord(d, s.parsed)
			if err != nil {
				pass.ignore(IgnoredNotAdmitted)
				continue
			}
			recs = append(recs, rec)
		}
	}
	return recs, pass, nil
}

// verify verifies record e of ID id under cands, and its second result is 0 for a record that verified and parsed,
// [IgnoredUnsigned] when no candidate's key signed it, and [IgnoredUnparsed] when it does not parse. The caller holds
// r.refresh. An error is a verifier that did not run to a verdict or a ctx that ended first, and no record is counted
// ignored on it.
func (r *Records) verify(ctx context.Context, cands []sigdoc.Candidate, keys map[string][sha256.Size]byte, id string, e *commonv1.Entry) (signed, IgnoreReason, error) {
	sigs := sigsDigest(e.GetSigs())
	if s, ok := r.signers[id]; ok && s.sigs == sigs && s.keys == keys[s.parsed.Namespace()] {
		return s, 0, nil
	}
	verified, err := sigdoc.VerifyAny(ctx, r.verifier, e.GetObject(), e.GetSigs(), cands)
	switch {
	case ctx.Err() != nil:
		return signed{}, 0, ctx.Err()
	case errors.Is(err, sshsig.ErrCannotVerify):
		return signed{}, 0, err
	case err != nil:
		return signed{}, IgnoredUnsigned, nil //nolint:nilerr // a signature that no head key gave is a record to ignore, not a failed pass
	}
	p, err := bundle.Parse(verified)
	if err != nil {
		return signed{}, IgnoredUnparsed, nil //nolint:nilerr // bytes that do not parse are a record to ignore, not a failed pass
	}
	return signed{sigs: sigs, keys: keys[verified.Namespace()], parsed: p}, 0, nil
}

// Revoked is check 6 for ask under d at now by the last pass, which it first reads when one is due. It returns
// [ErrNoRecords] when the last pass is not one to judge d by: of another head, more than 120 seconds old, or after now.
// Expiry reads a high-water mark that never falls, which each ask raises to now but not past [markAhead] after its ts.
func (r *Records) Revoked(ctx context.Context, d policydoc.Doc, ask agentdoc.Ask, now time.Time) (bool, error) {
	passErr := r.update(ctx, d, now)
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.set
	if err := s.judges(d, now, maxSetAge); err != nil {
		return false, errors.Join(err, passErr)
	}
	at := r.raise(ask, now)
	rev, ok := s.byHost[ask.Host]
	if !ok {
		rev = policydoc.Revoke(s.doc, ask.Host, s.recs, at)
		if _, named := s.doc.Hosts.Get(ask.Host); named {
			s.byHost[ask.Host] = rev
		}
	}
	q, err := certQuery(s.doc, ask)
	if err != nil {
		return false, err
	}
	return rev.RevokesCert(q), nil
}

// raise raises the mark to now, but not past [markAhead] after the ts of ask, and returns it. The caller holds r.mu.
func (r *Records) raise(ask agentdoc.Ask, now time.Time) time.Time {
	ceiling := time.Unix(int64(ask.TS), 0).Add(markAhead) //nolint:gosec // G115: canon decodes no integer above 2^53-1
	if now.After(ceiling) {
		now = ceiling
	}
	if now.After(r.mark) {
		r.mark = now
	}
	return r.mark
}

// judges returns why s is no set to judge d by at now: it is nil, of another head, or older than maxAge or newer than
// now.
func (s *recordSet) judges(d policydoc.Doc, now time.Time, maxAge time.Duration) error {
	switch {
	case s == nil:
		return fmt.Errorf("%w: no pass has read them", ErrNoRecords)
	case s.doc.Tenant != d.Tenant || s.doc.Version != d.Version || s.doc.Previous != d.Previous:
		return fmt.Errorf("%w: they were read under version %d, and the head is version %d", ErrNoRecords, s.doc.Version, d.Version)
	}
	if age := now.Sub(s.at); age < 0 || age > maxAge {
		return fmt.Errorf("%w: they were read %s before the clock", ErrNoRecords, age)
	}
	return nil
}

// certQuery is the certificate that [routinecert.Build] would make for ask under d. Checks 2 and 3 have parsed both
// keys before check 6 runs, so an error here is a caller that skipped them.
func certQuery(d policydoc.Doc, ask agentdoc.Ask) (bundle.CertQuery, error) {
	ca, err := names.KeyLine(d.RoutineCA)
	if err != nil {
		return bundle.CertQuery{}, fmt.Errorf("ca: the head's routine_ca: %w", err)
	}
	agent, _ := d.Agents.Get(ask.Agent)
	key, err := names.KeyLine(agent.Key)
	if err != nil {
		return bundle.CertQuery{}, fmt.Errorf("ca: the key of the ask's agent: %w", err)
	}
	// An ID with no serial gives 0, which no entry names, and check 7 refuses the ask as Invalid.
	serial, _ := certshape.Serial(ask.ID)
	return bundle.CertQuery{CA: ca, Key: key, Serial: serial, ID: ask.Agent, Principal: ask.Account + "@" + ask.Host, Command: ask.Command}, nil
}

// recordCandidates are the namespaces of a revocation record with the keys of d that may sign in each, and for each the
// SHA-256 of the keys of every namespace up to it. [sigdoc.VerifyAny] stops at the first namespace that finds a signer,
// so a change to an earlier namespace's keys can change a cached verdict.
func recordCandidates(d policydoc.Doc) ([]sigdoc.Candidate, map[string][sha256.Size]byte) {
	namespaces := bundle.RecordNamespaces()
	cands := make([]sigdoc.Candidate, 0, len(namespaces))
	digests := make(map[string][sha256.Size]byte, len(namespaces))
	var tried [][]byte
	for _, ns := range namespaces {
		keys, _ := policydoc.RecordKeys(d, ns) // ok is false only for a namespace of no record
		cands = append(cands, sigdoc.Candidate{Namespace: ns, Keys: keys})
		kd := keysDigest(keys)
		tried = append(tried, kd[:])
		digests[ns] = digestOf(tried)
	}
	return cands, digests
}

// sigsDigest is the [digestOf] of the set of sigs in byte order, so that the order a coordinator sends a record's
// signatures in, and a repeated signature, change nothing that [sigdoc.VerifyAny] decides.
func sigsDigest(sigs [][]byte) [sha256.Size]byte {
	set := slices.Clone(sigs)
	slices.SortFunc(set, bytes.Compare)
	return digestOf(slices.CompactFunc(set, bytes.Equal))
}

func keysDigest(keys []ssh.PublicKey) [sha256.Size]byte {
	blobs := make([][]byte, len(keys))
	for i, k := range keys {
		blobs[i] = k.Marshal()
	}
	return digestOf(blobs)
}

// digestOf is the SHA-256 of items, each with its length before it, so that 2 lists hash alike only when they are the same.
func digestOf(items [][]byte) [sha256.Size]byte {
	h := sha256.New()
	for _, b := range items {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		_, _ = h.Write(b)
	}
	return [sha256.Size]byte(h.Sum(nil))
}

func entrySize(e *commonv1.Entry) int {
	n := len(e.GetObject())
	for _, s := range e.GetSigs() {
		n += len(s)
	}
	return n
}
