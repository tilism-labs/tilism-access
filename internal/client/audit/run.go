package audit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	clockSkew       = 10 * time.Minute
	retention       = 30 * 24 * time.Hour
	routineLifetime = policydoc.MaxTTL*time.Second + certshape.Leeway
	firstWindow     = 2 * routineLifetime
)

func micros(d time.Duration) uint64 { return uint64(d.Microseconds()) } //nolint:gosec // G115: every caller passes a positive constant

// Run ends early, which stores nothing but the head bytes. These are failures of the run, not verdicts on the log.
var (
	ErrHeadFailed = errors.New("audit: the coordinator's head failed its check twice")
	// ErrClockAhead is a head whose ts is more than 10 minutes past the device's clock. The run keeps its bytes and lists a
	// clock alarm.
	ErrClockAhead       = errors.New("audit: the coordinator's clock and this device's disagree")
	ErrNotServed        = errors.New("audit: the coordinator did not serve the rows up to its head")
	ErrNoPolicy         = errors.New("audit: this device has no policy head to follow")
	ErrNothingToRestart = errors.New("audit: the device holds no head, so there is nothing to restart")
	// ErrState is an audit state that does not belong to this run: another tenant's, or one that completed a check and holds
	// no head, or holds a head and never completed one. It is refused and never read as a fresh state.
	ErrState = errors.New("audit: the state does not fit this run")
)

// The refusals of the chain check, which end it with the held head kept. Result.Refusal wraps 1 of them.
var (
	// ErrNotExtend is a head with a lower seq than the held one, or the held seq with another hash.
	ErrNotExtend = errors.New("audit: the log does not extend the held head")
	// ErrRewind is a not_found while the device holds a head.
	ErrRewind = errors.New("audit: the coordinator holds no row, and this device holds a head")
	// ErrFirstRow is the first returned row of a first check, which sits at a first_seq above 1 and is under 30 days
	// old.
	ErrFirstRow = errors.New("audit: the oldest row is too young for its predecessors to have been dropped")
	ErrGap      = errors.New("audit: the rows do not follow the held head, and are no allowed gap")
	// ErrRetention is a second retention jump in 1 run.
	ErrRetention = errors.New("audit: the coordinator dropped rows under the run twice")
	// ErrRows is a row that fails its checks, or a row of another tenant.
	ErrRows = errors.New("audit: a row fails its checks")
	// ErrTarget is a row at the target's seq that does not hash to the target's hash, or rows that pass the target.
	ErrTarget = errors.New("audit: the rows do not end at the head")
	// ErrLaterHead is a head of a later answer that has a lower seq than the target or another hash for the target's
	// row.
	ErrLaterHead = errors.New("audit: a later head contradicts the run's head")
)

// Policy is the owner's policy chain, which a run follows. It is the 1 owner of the chain, so the run walks nothing
// itself.
type Policy interface {
	// Floor is the newest policy version that the device has verified, which the run reads before Follow, because it is the
	// floor version of the head that the run stores.
	Floor() uint64
	// Anchor is the version and hash of the anchor of the policy record. A state that was made under another anchor is
	// dropped.
	Anchor(ctx context.Context) (version uint64, hash string, err error)
	Follow(ctx context.Context) (newest uint64, err error)
}

type Env struct {
	Service  *svc.Service
	Tenant   string
	Read     coordinator.Signer
	Verifier sigdoc.Verifier
	Policy   Policy
	Archive  Archive
	HostKeys HostKeys
	Now      func() time.Time
	Store    *Store
}

type Outcome int

const (
	Stored Outcome = iota + 1
	Unchanged
	// Empty is a run of a device that holds no head, against a tenant whose log has no row yet. It stores no head, so the
	// next run is still a first check.
	Empty
	Refused
)

// Result is what a run found. Issued is every cert.issued row that the chain check read and the issuance check judged, in
// ascending seq, without the row that only anchors the chain, and Outside counts the distinct logins under a CA that no verified
// policy version named, shown as outside Tilism Access with no alarm.
type Result struct {
	Outcome Outcome
	Refusal error
	Issued  []auditlog.Row
	Newest  uint64
	Hosts   []HostResult
	Outside int
}

// Run is 1 run through the login check for the state s, and returns the state it leaves, storing it in env.Store only when the
// run completed its chain check, refused, or ended on a head of the coordinator's clock. The caller holds
// [keys.Admin.LockedState] from the read of s to this call's return, and Run takes no lock. A refusal is no error: it is stored
// and returned as [Refused].
func Run(ctx context.Context, env Env, s State) (State, Result, error) { return env.run(ctx, s, false) }

// Restart reads as a first check does and replaces the held head with the run's head once it chains, listing the gap, but keeps
// the held head's floor version and sets the bound of every key seen dropped to 0. A restart that ends early or refuses stores
// what [Run] stores and drops no head. The caller holds the owner state's lock as [Run] says.
func Restart(ctx context.Context, env Env, s State) (State, Result, error) {
	return env.run(ctx, s, true)
}

type run struct {
	Env
	restart  bool
	now      uint64
	state    State
	keys     []ssh.PublicKey
	target   auditlog.Head
	signed   SignedHead
	issued   []auditlog.Row
	versions []version
	logins   *loginCheck
	outside  map[string]bool
}

func (e Env) run(ctx context.Context, s State, restart bool) (State, Result, error) {
	r := &run{Env: e, restart: restart, now: uint64(e.Now().UnixMicro()), state: s.detach()}
	res, err := r.execute(ctx)
	var refused *refusal
	var ahead *clockAhead
	switch {
	case errors.As(err, &refused):
		res, err = Result{Outcome: Refused, Refusal: refused.err}, r.keepRefusal(refused.head)
	case errors.As(err, &ahead):
		if err = r.keepClock(ahead.head, ahead.at); err == nil {
			err = ErrClockAhead
		}
	}
	if err == nil || errors.Is(err, ErrClockAhead) {
		if saveErr := e.Store.Save(r.state); saveErr != nil {
			return s, Result{}, fmt.Errorf("audit: the run could not be stored: %w", saveErr)
		}
		// The archive is pruned once the state that needs the versions is stored, so that a failed store loses none of them.
		if from := keepFrom(r.state, res.Newest); err == nil && from > 0 {
			if pruneErr := e.Archive.Prune(from); pruneErr != nil {
				return r.state, res, fmt.Errorf("audit: the run is stored, and the policy archive could not be pruned: %w", pruneErr)
			}
		}
		return r.state, res, err
	}
	return s, Result{}, err
}

// execute returns a refusal and a clock alarm as errors of their own types, which [Env.run] turns into a stored state.
func (r *run) execute(ctx context.Context) (Result, error) {
	floor := r.Policy.Floor()
	if floor == 0 {
		return Result{}, ErrNoPolicy
	}
	if err := r.adoptAnchor(ctx); err != nil {
		return Result{}, err
	}
	if err := r.precheck(); err != nil {
		return Result{}, err
	}
	pending := r.state.unboundedDrops()
	// Hosts are read before the head, so that a login that a report holds has its row under the head that is fetched next.
	reads, err := r.readHosts(ctx)
	if err != nil {
		return Result{}, err
	}
	if err := r.loadKeys(ctx); err != nil {
		return Result{}, err
	}
	first, found, err := r.fetch(ctx, r.firstRequest())
	switch {
	case err != nil:
		return Result{}, err
	case !found && r.state.Held != nil:
		return Result{}, &refusal{err: ErrRewind}
	case !found:
		return r.empty(ctx, reads)
	}
	r.target, r.signed = first.head, first.signed
	newest, err := r.follow(ctx)
	if err != nil {
		return Result{}, err
	}
	// The issuance check reads the held head's floor version, and whether this is the first check, as they were before the
	// chain check stored the run's head.
	scope := r.scopeStart(newest)
	w, err := r.chainCheck(ctx)
	if err != nil {
		return Result{}, err
	}
	if err := r.store(floor, w, pending); err != nil {
		return Result{}, err
	}
	hosts, err := r.checkLogs(ctx, scope, newest, w.equal, reads)
	if err != nil {
		return Result{}, err
	}
	res := Result{Outcome: Stored, Issued: r.issued, Newest: newest, Hosts: hosts, Outside: len(r.outside)}
	if w.equal {
		res.Outcome = Unchanged
	}
	return res, nil
}

// adoptAnchor drops a state that was made under another anchor, so the run starts with no state; any other state records its
// anchor.
func (r *run) adoptAnchor(ctx context.Context) error {
	version, hash, err := r.Policy.Anchor(ctx)
	if err != nil {
		return fmt.Errorf("audit: the anchor of the policy record could not be read: %w", err)
	}
	s := &r.state
	if s.AnchorVersion != 0 && (s.AnchorVersion != version || s.AnchorHash != hash) {
		*s = New()
	}
	s.AnchorVersion, s.AnchorHash = version, hash
	return nil
}

type scope struct {
	from       uint64
	firstCheck bool
}

// scopeStart starts at the floor version of the held head, which a restart keeps, or at the newest version alone for a device
// that holds no head.
func (r *run) scopeStart(newest uint64) scope {
	if held := r.state.Held; held != nil {
		return scope{from: held.Floor}
	}
	return scope{from: newest, firstCheck: true}
}

// checkLogs runs the issuance check, coverage and the login check after the chain check, and is the 1 owner of that order. A run
// of an empty log follows it too, because a login that no row clears is an alarm whether or not the log holds a row.
func (r *run) checkLogs(ctx context.Context, sc scope, newest uint64, noRows bool, reads []hostRead) ([]HostResult, error) {
	if err := r.checkIssuance(ctx, sc, newest, noRows); err != nil {
		return nil, err
	}
	r.logins, r.outside = newLoginCheck(&r.state, r.Archive, r.versions), make(map[string]bool)
	hosts, err := r.coverage(ctx, reads)
	if err != nil {
		return nil, err
	}
	if err := r.release(); err != nil {
		return nil, err
	}
	return hosts, nil
}

// checkIssuance notes the routine CA key of every version that the archive holds even in a first check, which judges against the
// newest version alone, because a login under an older vendor CA key must be judged and not shown as outside Tilism Access.
func (r *run) checkIssuance(ctx context.Context, sc scope, newest uint64, noRows bool) error {
	readFrom := sc.from
	if sc.firstCheck {
		readFrom = 0
	}
	docs, err := r.Archive.Versions(ctx, readFrom)
	if err != nil {
		return fmt.Errorf("audit: the policy versions could not be read: %w", err)
	}
	if sc.firstCheck {
		if err := r.state.noteRoutineCAs(docs); err != nil {
			return err
		}
		docs = fromVersion(docs, sc.from)
	}
	versions, err := readVersions(docs)
	if err != nil {
		return err
	}
	if len(versions) == 0 || versions[len(versions)-1].number != newest {
		return fmt.Errorf("%w: it ends at version %d, and the run followed to %d", ErrArchive, last(versions), newest)
	}
	r.state.noteVersions(versions)
	if !noRows {
		rows, err := readIssued(r.issued)
		if err != nil {
			return err
		}
		check, err := newIssuanceCheck(versions, sc.from, r.state.DropBounds, r.now)
		if err != nil {
			return err
		}
		if err := r.state.keep(rows, check, sc.firstCheck); err != nil {
			return err
		}
	}
	r.versions = versions
	return nil
}

// release must run after coverage has moved the hosts' judged-through times. It drops the kept rows that the drop rules release
// and the host entries that no listed host and no kept row needs.
func (r *run) release() error {
	listed := r.versions[len(r.versions)-1].hosts
	if err := r.state.dropKept(listed, r.now); err != nil {
		return err
	}
	r.state.pruneHosts(listed)
	return nil
}

func last(versions []version) uint64 {
	if len(versions) == 0 {
		return 0
	}
	return versions[len(versions)-1].number
}

// keepFrom is the oldest policy version that a later run may need: the held head's floor version and the oldest scope of a kept
// row, and for a state that holds neither, the newest version. 0 is none.
func keepFrom(s State, newest uint64) uint64 {
	from := newest
	if s.Held != nil {
		from = min(from, s.Held.Floor)
	}
	for _, row := range s.Kept {
		from = min(from, row.ScopeFrom)
	}
	return from
}

func (r *run) follow(ctx context.Context) (uint64, error) {
	newest, err := r.Policy.Follow(ctx)
	if err != nil {
		return 0, fmt.Errorf("audit: the policy chain could not be followed: %w", err)
	}
	return newest, nil
}

// empty ends a run whose tenant has no row, for a device that holds no head, keeping no head and not setting Checked so that
// the first row of the log is read as a first check. It still runs coverage and the login check, so that a coordinator that
// answers not_found can't hide the logins that the hosts report.
func (r *run) empty(ctx context.Context, reads []hostRead) (Result, error) {
	newest, err := r.follow(ctx)
	if err != nil {
		return Result{}, err
	}
	hosts, err := r.checkLogs(ctx, r.scopeStart(newest), newest, true, reads)
	if err != nil {
		return Result{}, err
	}
	r.state.LastRun = uint64(r.Now().UnixMicro())
	return Result{Outcome: Empty, Newest: newest, Hosts: hosts, Outside: len(r.outside)}, nil
}

// precheck holds the state to the run: the tenant's own, a held head exactly when a check has completed, and a head to drop
// for a restart.
func (r *run) precheck() error {
	s := r.state
	switch {
	case s.Held != nil && s.Held.Tenant != r.Tenant:
		return fmt.Errorf("%w: the held head is of another tenant", ErrState)
	case (s.Held != nil) != s.Checked:
		return fmt.Errorf("%w: a head is held exactly when a chain check has completed, and it is not", ErrState)
	case r.restart && s.Held == nil:
		return ErrNothingToRestart
	}
	return nil
}

// loadKeys reads the audit-head keys that the coordinator names in this run. A key line that is no key refuses the answer,
// because a half-read list could leave out the key that signed.
func (r *run) loadKeys(ctx context.Context) error {
	resp, err := coordinator.GetCoordinatorKeys(ctx, r.Service, r.Tenant, r.Read)
	if err != nil {
		return fmt.Errorf("audit: the coordinator's keys could not be read: %w", err)
	}
	for _, line := range resp.GetAuditHeadKeys() {
		key, err := names.KeyLine(line)
		if err != nil {
			return fmt.Errorf("audit: the coordinator named an audit-head key that is no key: %w", err)
		}
		r.keys = append(r.keys, key)
	}
	if len(r.keys) == 0 {
		return errors.New("audit: the coordinator named no audit-head key")
	}
	return nil
}

type page struct {
	head     auditlog.Head
	signed   SignedHead
	firstSeq uint64
	rows     [][]byte
}

type refusal struct {
	err  error
	head *SignedHead
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(err error, head SignedHead) error { return &refusal{err: err, head: &head} }

type clockAhead struct {
	head SignedHead
	at   uint64
}

func (c *clockAhead) Error() string { return ErrClockAhead.Error() }

// fetch is 1 call of ListAuditRows whose head must verify under a key of this run, for the device's tenant; a head that fails is
// asked for again once, and a second failure ends the run. A head more than 10 minutes ahead is a [clockAhead], and found is
// false for a tenant with no row.
func (r *run) fetch(ctx context.Context, req *ownerv1.ListAuditRowsRequest) (p page, found bool, err error) {
	for attempt := 0; ; attempt++ {
		resp, ok, err := coordinator.ListAuditRows(ctx, r.Service, r.Tenant, r.Read, req)
		if err != nil || !ok {
			return page{}, false, err
		}
		h := resp.GetHead()
		head, err := auditlog.VerifyHead(ctx, r.Verifier, r.keys, r.Tenant, h.GetPayload(), h.GetSig(), h.GetKey())
		if err == nil {
			signed := SignedHead{Key: h.GetKey(), Payload: string(h.GetPayload()), Sig: string(h.GetSig())}
			if head.TS > r.now+micros(clockSkew) {
				return page{}, false, &clockAhead{head: signed, at: head.TS}
			}
			return page{head: head, signed: signed, firstSeq: resp.GetFirstSeq(), rows: resp.GetRows()}, true, nil
		}
		if attempt > 0 || ctx.Err() != nil {
			return page{}, false, fmt.Errorf("%w: %w", ErrHeadFailed, err)
		}
	}
}

func (r *run) firstRequest() *ownerv1.ListAuditRowsRequest {
	req := &ownerv1.ListAuditRowsRequest{Limit: 1}
	if held := r.state.Held; held != nil && !r.restart {
		req.FromSeq = held.Seq + 1
	}
	return req
}

// store applies a chain check that passed to the state and clears the refused heads and the standing of the refusal. It moves the bound of each key that an
// earlier run saw dropped to the head that this run stored or found equal, and of no key that this run saw dropped; a restart sets every bound to 0.
func (r *run) store(floor uint64, w walked, pending []string) error {
	s := &r.state
	old := s.Held
	s.RefusedFirst, s.RefusedLatest, s.RefusalStands = nil, nil, false
	s.LastRun = uint64(r.Now().UnixMicro())
	if w.equal {
		s.bindDrops(pending, r.target.Seq)
		return nil
	}
	held := floor
	if r.restart && old != nil {
		held = old.Floor
		s.zeroDrops()
	} else {
		s.bindDrops(pending, r.target.Seq)
	}
	s.Held = &HeldHead{Floor: held, Hash: r.target.Hash, Seq: r.target.Seq, Signed: r.signed, Tenant: r.target.Tenant, TS: r.target.TS}
	if !s.Checked {
		s.Checked, s.FirstCheckSeq = true, r.target.Seq
	}
	if w.start != 0 {
		s.Start = w.start
	}
	if old != nil && w.start != 0 {
		return s.Open.Add("", KindGap, Entry{At: old.TS, To: w.start})
	}
	return nil
}

// keepRefusal records a refusal: the held head stays, the refused head's bytes are kept, the refusal is marked as standing
// and an open entry is listed. The mark, and not the entry, says that a refusal stands, because the owner may dismiss the
// entry.
func (r *run) keepRefusal(head *SignedHead) error {
	s := &r.state
	s.keepRefused(head)
	s.RefusalStands = true
	var since uint64
	if s.Held != nil {
		since = s.Held.TS
	}
	return s.Open.Add("", KindRefusal, Entry{At: r.now, Since: since})
}

func (r *run) keepClock(head SignedHead, at uint64) error {
	r.state.keepRefused(&head)
	return r.state.Open.Add("", KindClock, Entry{At: at})
}

func (s *State) keepRefused(head *SignedHead) {
	if head == nil {
		return
	}
	if s.RefusedFirst == nil {
		first := *head
		s.RefusedFirst = &first
	}
	latest := *head
	s.RefusedLatest = &latest
}

func (s State) unboundedDrops() []string {
	var out []string
	for _, d := range s.DropBounds {
		if !d.Bounded {
			out = append(out, d.Fingerprint)
		}
	}
	return out
}

func (s *State) bindDrops(keys []string, seq uint64) {
	for i, d := range s.DropBounds {
		if !d.Bounded && slices.Contains(keys, d.Fingerprint) {
			s.DropBounds[i].Bounded, s.DropBounds[i].Seq = true, seq
		}
	}
}

func (s *State) zeroDrops() {
	for i := range s.DropBounds {
		s.DropBounds[i].Bounded, s.DropBounds[i].Seq = true, 0
	}
}

// detach is s with its own open groups and drop bounds, which a run changes in place, so that the state that the caller passed
// stays as it was.
func (s State) detach() State {
	s.DropBounds = slices.Clone(s.DropBounds)
	s.Hosts = slices.Clone(s.Hosts)
	s.Kept = slices.Clone(s.Kept)
	s.RoutineCAs = slices.Clone(s.RoutineCAs)
	s.Open.Groups = slices.Clone(s.Open.Groups)
	for i := range s.Open.Groups {
		s.Open.Groups[i].Entries = slices.Clone(s.Open.Groups[i].Entries)
	}
	return s
}
