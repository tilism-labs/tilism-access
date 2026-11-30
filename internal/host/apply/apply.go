// Package apply is the pipeline that applies 1 verified grants document end to end, and the run around it, which holds the
// state lock. A document is staged before it is armed or published and recorded as applied only once its generation is
// live, so the next run's prologue can tell a document that went live from one that never did. Only a document that
// bundle.CompareForWindow's WindowArms arms is armed, so that no revert gives back access that a document removed.
package apply

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/revert"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/sessions"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

var (
	ErrNotLocked = errors.New("apply: a document is applied only inside Run, which holds the state lock")
	// ErrReverted is why a document that a revert undid counts as refused: it was armed and not confirmed, or the login
	// probe refused it.
	ErrReverted = errors.New("apply: the document was reverted, since it was not confirmed")
	// ErrProbeWaits is why Apply defers a document while a change that is armed, or a first document, waits for the login
	// probe. It is no refusal, and sync delivers the document again.
	ErrProbeWaits = errors.New("apply: the document waits, since a change waits for the login probe")
	// ErrConfirmWaits is why publish defers a document that would land unarmed while any change waits to be confirmed or
	// reverted. It is no refusal, and sync delivers the document again once the change is confirmed or reverted.
	ErrConfirmWaits = errors.New("apply: the document waits, since a change waits to be confirmed or reverted")
	// ErrPrologueFailed is why the inbox defers a grants document in a run whose prologue failed. It is no refusal, and
	// sync delivers the document again.
	ErrPrologueFailed = errors.New("apply: the document waits, since the run's prologue failed")
	ErrBadConfig      = errors.New("apply: not a pipeline that can apply")
	ErrRolledBack     = errors.New("apply: this server is rolled back, so nothing applies, waits to be confirmed or reverts")
)

type Config struct {
	StateDir    string
	Store       *state.Store
	Generations *generation.Store
	Publisher   *generation.Publisher
	Runner      revert.Runner
	Platform    platform.Platform
	Verifier    sigdoc.Verifier
	// Probe is the login probe of the live generation: nil for a pass, loginprobe.ErrRefused for a refusal, and any
	// other error for a probe that could not tell.
	Probe func(ctx context.Context) error
	// PrivsepDir makes sshd's privilege separation directory when the host lacks it. A run calls it first, ahead of
	// everything that starts an sshd.
	PrivsepDir func() error
	// Floor is the check that the host's OpenSSH can list a key revocation list, with generation.ErrNoKRLListing for a host
	// that cannot. publish refuses only a document that gives access, since a narrowing, a revocation, a revert and a heal
	// must land on any host.
	Floor     func(ctx context.Context) error
	HostKey   ssh.PublicKey
	RootReach Scanner
	Processes platform.Processes
	Logins    sessions.Logins
	Killer    sessions.Killer
	// Clock is the wall clock, which the end of a session is read against. The other rules of a run read the time mark
	// instead, and a change that waits reads Boot.
	Clock func() time.Time
	// Boot is the platform's boot clock and boot ID, which the deadline of a change that waits and the login probe's bound
	// run on, so that no setting of the wall clock moves either.
	Boot func() (platform.Boot, error)
	// Family is the OS family of the host, which the build fixes and no document can change. It judges the groups that a
	// role gives.
	Family   rootgroups.Family
	Accounts Accounts
	TPM      tpmkey.Chip
	Etc      string
	LiveKRL  func(ctx context.Context, keys [][]byte) ([]bool, error)
}

type Scanner interface {
	Scan(ctx context.Context, users []string, roles rootreach.RoleSudo) (rootreach.Result, error)
}

var _ Scanner = rootreach.Env{}

// Pipeline applies documents under the state lock. It is for 1 goroutine, and 1 Run at a time.
type Pipeline struct {
	cfg            Config
	check          *verify.Checker
	guard          *revert.Guard
	crash          func(point string) error
	scanTimeout    time.Duration
	enforceTimeout time.Duration

	running    bool
	mark       time.Time
	report     Report
	waited     int
	ahead      func(context.Context)
	last       func() (hostreport.AppliedReport, bool, error)
	budget     runBudget
	scanCut    bool
	superseded string
	requests   []verify.Signed
	unmoved    bool
	full       fullWait
}

func New(c Config) (*Pipeline, error) {
	if c.Store == nil || c.Generations == nil || c.Publisher == nil || c.Runner == nil || c.Platform == nil || c.Verifier == nil ||
		c.Probe == nil || c.PrivsepDir == nil || c.Floor == nil || c.HostKey == nil || c.RootReach == nil || c.Processes == nil || c.Logins == nil || c.Killer == nil ||
		c.Clock == nil || c.Boot == nil || c.Accounts == nil || c.TPM == nil || c.LiveKRL == nil {
		return nil, fmt.Errorf("%w: a field of the config is missing", ErrBadConfig)
	}
	if !filepath.IsAbs(c.Etc) || filepath.Clean(c.Etc) != c.Etc {
		return nil, fmt.Errorf("%w: the etc directory %q is not an absolute, clean path", ErrBadConfig, c.Etc)
	}
	if err := accounts.CheckFamily(c.Family); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadConfig, err)
	}
	p := &Pipeline{cfg: c, check: verify.New(c.Verifier, c.Store, c.Generations)}
	g, err := revert.New(c.StateDir, c.Runner, c.Platform, c.Publisher, c.Store, p.revertFacts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadConfig, err)
	}
	p.guard = g
	return p, nil
}

// Trigger is what started a run; a run with RevertID reverts the change of that ID whatever the clock says, unless it was
// confirmed. Begin and End run under the state lock around the whole run, and End is called whatever the run's error.
// Revert marks the waiting change as the owner's revert before probeArmed, so the run's own probe never confirms it.
type Trigger struct {
	RevertID string
	Inbox    *Inbox
	Begin    func(ctx context.Context)
	End      func(ctx context.Context, rep Report) error
	Last     func() (hostreport.AppliedReport, bool, error)
	RollBack bool
	Revert   bool
}

type Options struct{ ConfirmWithin time.Duration }

type Outcome struct {
	Verdict verify.Verdict
	Applied bool
	Armed   bool
}

type Report struct {
	// Refused are the documents that a revert of this run undid, oldest first. Rejected is the newest document that this
	// run refused.
	Refused  []string
	Rejected *report.Rejected
	Dangers  []string
	Ended    int
	// Expired is that the live generation at the end of the run was rendered at or after its document's expiry, and
	// LiveDocument is the hash of that document. Both come from 1 read of the generation's manifest.
	Expired      bool
	LiveDocument string
	Pulled       hostspool.Pulled
	// Kept is how many records the inbox step wrote to the host's state, which changes the digest that a sync proof must
	// hold. Pulled's tally is no stand-in, since it counts a record that was kept and not rendered as failed.
	Kept int
	// RollBackPending is that the host is rolled back and sshd may still serve tilism's drop-in, and RolledBack that the
	// run found the rollback done. A run that failed before it could tell has neither.
	RollBackPending, RolledBack bool
	// Signings are the signer step's lines for the host's log, 1 for each request that it signed or refused. None holds
	// text of a request that no agent's key verified.
	Signings []string
}

// Run takes the state lock, runs the prologue, the inbox step when t has an inbox, then body, ends the sessions that the
// applied state no longer admits, and last judges the requests that the inbox held. A prologue that fails skips body, the
// epilogue and the signer and stages no grants document, since a publish over a state that cannot be believed could widen
// access, but the inbox's revocation records still land. The Report is the run's whatever the error.
func (p *Pipeline) Run(ctx context.Context, t Trigger, body func(context.Context) error) (rep Report, err error) {
	unlock, err := p.cfg.Store.Lock(ctx)
	if err != nil {
		return Report{}, err
	}
	p.running, p.report, p.waited, p.ahead, p.last = true, Report{}, 0, nil, t.Last
	p.budget, p.scanCut, p.superseded, p.requests, p.unmoved, p.full = runBudget{start: p.cfg.Clock()}, false, "", nil, false, fullWait{}
	defer func() {
		p.running = false
		err = errors.Join(err, unlock())
	}()
	if t.Begin != nil {
		t.Begin(ctx)
	}
	err = p.run(ctx, t, body)
	p.liveExpired()
	if t.End != nil {
		err = errors.Join(err, t.End(ctx, p.report))
	}
	return p.report, err
}

// liveExpired reads the live generation after the run's last publish, so that a run that renders nothing reports what
// an earlier one rendered.
func (p *Pipeline) liveExpired() {
	live, err := p.cfg.Generations.LiveRendered()
	if err != nil {
		return
	}
	p.report.Expired, p.report.LiveDocument = live.Expired, live.Document
}

func (p *Pipeline) run(ctx context.Context, t Trigger, body func(context.Context) error) error {
	if err := p.cfg.PrivsepDir(); err != nil {
		p.danger("sshd's privilege separation directory cannot be made: " + err.Error())
	}
	if t.RollBack {
		if err := p.cfg.Store.RollBack(ctx); err != nil {
			return err
		}
	}
	switch off, err := p.cfg.Store.RolledBack(ctx); {
	case err != nil:
		return p.degraded(ctx, "the rollback marker cannot be read", err)
	case off && body != nil:
		return errors.Join(p.whileRolledBack(ctx, t), ErrRolledBack)
	case off:
		return p.whileRolledBack(ctx, t)
	}
	if err := p.advanceMark(ctx); err != nil {
		return p.markFailed(ctx, err)
	}
	if err := p.prologue(ctx, t); err != nil {
		return p.prologueFailed(ctx, t, err)
	}
	// Before the inbox and the body, which could otherwise apply a document that a crash left kept and unlisted.
	lerr := p.listKept(ctx)
	var ierr, berr error
	if t.Inbox != nil {
		ierr = p.inbox(ctx, *t.Inbox, p.sink(*t.Inbox))
	}
	if body != nil {
		berr = errors.Join(body(ctx), p.readmitPending(ctx), p.Revoke(ctx))
	}
	if t.Inbox == nil && body == nil {
		// a timer run whose inbox did not open still renders what retryRoles marked, since the marker holds the live keys
		// wider than the host until a render lands
		ierr = p.Revoke(ctx)
	}
	// The signer comes last, so that a slow TPM holds off no step that publishes, reverts or confirms.
	return errors.Join(lerr, ierr, berr, p.waitLine(ctx), p.enforce(ctx), p.epilogue(ctx), p.signStep(ctx, t.Inbox, ierr != nil))
}

// prologueFailed stages no grants document but still lands the inbox's revocation records and renders them, so that a new
// revocation reaches sshd however long the failure lasts. Over an applied document or record store that cannot be read,
// nothing renders and the inbox waits for a later run.
func (p *Pipeline) prologueFailed(ctx context.Context, t Trigger, err error) error {
	if unread := p.renderable(ctx); unread != nil {
		return p.stopped(ctx, "the run applies and publishes nothing and leaves its inbox, since its prologue failed and the applied document or the record store cannot be read",
			fmt.Errorf("%w: %w", err, unread))
	}
	p.danger("the run stages no grants document, since its prologue failed, and it still lands revocation records and ends revoked sessions: " + err.Error())
	var ierr error
	if t.Inbox != nil {
		ierr = p.inbox(ctx, *t.Inbox, stagingNothingSink{p.sink(*t.Inbox), fmt.Errorf("%w: %w", ErrPrologueFailed, err)})
	} else {
		ierr = p.Revoke(ctx)
	}
	return errors.Join(err, ierr, p.enforce(ctx))
}

// renderable is nil when a render can read what it renders from: the applied document and the list of the record store.
// A record file that does not load is no such failure, since every render goes around it.
func (p *Pipeline) renderable(ctx context.Context) error {
	if _, _, err := p.cfg.Store.Applied(ctx); err != nil {
		return err
	}
	return p.cfg.Store.RecordsReadable(ctx)
}

func (p *Pipeline) waitLine(ctx context.Context) error {
	p.budgetLine()
	why, err := p.waits(ctx)
	if err != nil {
		return err
	}
	if why != "" {
		p.danger(fmt.Sprintf("grants documents of the inbox wait for the login probe (%d in this run), and revocation records land, since %s", p.waited, why))
		return nil
	}
	if p.waited == 0 {
		return nil
	}
	rec, held, err := p.guard.Read(ctx)
	if err != nil || !held {
		return err
	}
	p.danger(fmt.Sprintf("grants documents of the inbox that only narrow wait until the change to %s is confirmed or reverted (%d in this run), and revocation records land", lastOf(rec), p.waited))
	return nil
}

func (p *Pipeline) advanceMark(ctx context.Context) error {
	var g bundle.Grants
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return err
	}
	if ok {
		if g, err = grantsOf(doc); err != nil {
			return err
		}
	}
	m, err := report.AdvanceMark(ctx, p.cfg.Store, p.cfg.Clock(), g)
	if err != nil {
		return err
	}
	p.mark = time.Unix(int64(m), 0) //nolint:gosec // G115: the mark is at most 2^53-1
	return nil
}

func (p *Pipeline) markFailed(ctx context.Context, err error) error {
	return p.degraded(ctx, "its time mark could not be set", err)
}

// degraded still ends the sessions that the applied state no longer admits, so a full /var or a damaged marker does not
// keep a revoked session. Entries are judged at the stored time mark, since a zero mark would end the session of a newer
// certificate that reuses a lapsed entry's ID.
func (p *Pipeline) degraded(ctx context.Context, since string, err error) error {
	if m, merr := p.cfg.Store.TimeMark(ctx); merr == nil {
		p.mark = time.Unix(int64(m), 0) //nolint:gosec // G115: the mark is at most 2^53-1
	}
	return p.stopped(ctx, "the run goes no further, since "+since, err)
}

// stopped ends the sessions that the applied state no longer admits and gives 1 danger line that says whether it judged
// them. A run that cannot read the applied document or the record store must not say that revoked sessions end.
func (p *Pipeline) stopped(ctx context.Context, line string, err error) error {
	judged, eerr := p.judgeSessions(ctx)
	if judged {
		line += ", and it still ends revoked sessions"
	} else {
		line += ", and it ends no revoked session, since it cannot judge them"
	}
	p.danger(line + ": " + err.Error())
	return errors.Join(err, eerr)
}

// Apply verifies in, the signatures before anything else, then the document, its chain and the floor against the
// applied state, and applies it only when it is accepted. A stale document is nothing new and a refused one is the
// run's Rejected.
func (p *Pipeline) Apply(ctx context.Context, in verify.Signed, o Options) (Outcome, error) {
	if !p.running {
		return Outcome{}, ErrNotLocked
	}
	v, err := p.check.Grants(ctx, in.Raw, in.Sigs, p.mark)
	if err != nil {
		return Outcome{}, err
	}
	return p.publish(ctx, v, in, o)
}

// publish stages an accepted document, arms it when change says it arms, and publishes it, and a failure before the swap takes the stage, the
// arm and the accounts back. It is Deferred with ErrProbeWaits while a change waits for its probe, with ErrConfirmWaits when it would not arm
// while a change waits to be confirmed, and with ErrRunBudget once the run is RunBudget old. While a record is quarantined, a document whose
// render would pass the bound on the revoked set is Deferred with bundle.ErrRevokedFull.
func (p *Pipeline) publish(ctx context.Context, v verify.GrantsVerdict, in verify.Signed, o Options) (Outcome, error) {
	out := Outcome{Verdict: v.Verdict}
	switch v.Outcome {
	case verify.Accepted:
		if why, err := p.waits(ctx); err != nil || why != "" {
			if why != "" {
				p.waited++
			}
			return Outcome{Verdict: verify.Verdict{Outcome: verify.Deferred, Reason: ErrProbeWaits}}, err
		}
		// The run's first document is not held off here, however old the run is, so that a run that is cut always moved on.
		if p.budget.documents > 0 && p.budgetSpent() {
			return p.deferUnderBudget(ErrRunBudget), nil
		}
		p.budget.documents++
	case verify.Refused:
		p.report.Rejected = &report.Rejected{Hash: bundle.RecordID(in.Raw), Why: v.Reason}
		return out, nil
	case verify.Replay, verify.Stale, verify.Deferred:
		return out, nil
	default:
		return out, fmt.Errorf("apply: verify gave no outcome that apply knows: %v", v.Outcome)
	}
	if err := p.recordsAhead(ctx); err != nil {
		return out, err
	}
	// The earlier document's readmission ends here, before anything is staged, so that no readmission sits between this
	// document's swap and a revert that is due.
	switch err := p.finishReadmission(ctx, v.Doc.Hash()); {
	case errors.Is(err, ErrRunBudget):
		return p.deferUnderBudget(err), nil
	case err != nil:
		return out, err
	}
	next, err := p.inputOf(ctx, v.Doc)
	if waits, ok := p.deferWhileFull(err); ok {
		return waits, nil
	}
	if err != nil {
		return out, err
	}
	grants := next.Grants
	applied, have, err := p.cfg.Store.Applied(ctx)
	if err != nil {
		return out, err
	}
	widen, arms := false, false
	if have {
		// change is the last use of this input, which it lets go once rendered.
		widen, arms, err = p.change(ctx, applied, next)
		if waits, ok := p.deferWhileFull(err); ok {
			return waits, nil
		}
		if err != nil {
			return out, err
		}
	} else if o.ConfirmWithin != 0 {
		p.danger("--confirm-within is ignored for a first document, which has no document before it to go back to, so the login probe alone judges it")
	}
	// A document that lands unarmed while a change waits is named by no record, so the change's revert would give back
	// what the document took away, and it waits before anything is staged. One that arms joins the change, which the
	// revert undoes with it.
	if have && !arms {
		rec, held, err := p.guard.Read(ctx)
		if err != nil {
			return out, err
		}
		if held {
			p.waited++
			return Outcome{Verdict: verify.Verdict{Outcome: verify.Deferred, Reason: fmt.Errorf("%w: the change to %s", ErrConfirmWaits, lastOf(rec))}}, nil
		}
	}
	// What gives access, a first document included, faces the lockout checks and a failed account step.
	gives := widen || !have
	// The 1 gate of the host's floor: every document that stages comes through here, no revocation, revert or heal does, and
	// only a document that gives access is refused. A narrowing goes on with the floor's text as a danger line, and a refusal
	// fails this document alone, so the run still lands its inbox's records and ends revoked sessions.
	if err := p.cfg.Floor(ctx); err != nil {
		p.danger(err.Error())
		if gives {
			return out, fmt.Errorf("apply: the document is not applied: %w", err)
		}
	}
	a := verify.Applying{Signed: in, Doc: v.Doc, Step: v.Step, Generation: "apply-" + rand.Text()}
	if err := p.cfg.Store.Stage(ctx, a); err != nil {
		return out, err
	}
	if err := p.at("staged"); err != nil {
		return out, err
	}
	var rec revert.Record
	if arms {
		if rec, err = p.arm(ctx, applied.Hash(), a, o.ConfirmWithin); err != nil {
			return out, errors.Join(err, p.undo(ctx, a))
		}
	}
	if err := p.documentAccounts(ctx, grants, gives); err != nil {
		return out, p.failBeforeSwap(ctx, a, err)
	}
	if err := p.at("accounts"); err != nil {
		return out, err
	}
	// The render reads the accounts that the step made, and the scan the drop-ins.
	if next, err = p.inputOf(ctx, v.Doc); err != nil {
		return out, p.failBeforeSwap(ctx, a, err)
	}
	var dangers []string
	if gives {
		dangers, err = p.cfg.Publisher.PublishWidening(ctx, a.Generation, v.Doc.Hash(), next)
	} else {
		dangers, err = p.cfg.Publisher.Publish(ctx, a.Generation, v.Doc.Hash(), next)
	}
	switch {
	case errors.Is(err, generation.ErrPublished):
		p.danger(err.Error())
	case errors.Is(err, generation.ErrSwapUnknown):
		return out, err // the stage and the arm stay for settle, which reads the link again
	case err != nil:
		return out, p.failBeforeSwap(ctx, a, err)
	}
	p.keptLive(ctx)
	p.danger(dangers...)
	if err := p.at("published"); err != nil {
		return out, err
	}
	if !have {
		out.Applied, err = p.first(ctx, a)
		return out, err
	}
	if err := p.record(ctx, a); err != nil {
		return out, err
	}
	out.Applied, out.Armed = true, arms
	return out, p.judge(ctx, arms, rec, &out)
}

// failBeforeSwap takes back the stage and the arm of a document that cannot go live and brings the host's accounts back to
// the applied document, or to none for a first document. Naming a refused document on a rolled-back host comes last, so
// that no failure of the listing holds off the cleanup.
func (p *Pipeline) failBeforeSwap(ctx context.Context, a verify.Applying, err error) error {
	failed := errors.Join(err, p.undo(ctx, a))
	p.converge(ctx)
	return errors.Join(failed, p.rejectBeforeSwap(ctx, a, err))
}

// change reports whether publishing next in place of the applied document widens access and whether it arms the confirm
// window. Only an armed document can be reverted, since a revert of a narrowing would give back access that it removed.
// next is rendered before prev's input is made, so the collector can free each input and the pass stays within apply's
// memory limit.
func (p *Pipeline) change(ctx context.Context, applied bundle.Parsed, next render.Input) (widen, arms bool, err error) {
	nextGrants, nextStrict := next.Grants, next.Strict()
	now, nowErr := widenRender(next)
	prev, err := p.inputOf(ctx, applied)
	if err != nil {
		return false, false, err
	}
	prevGrants := prev.Grants
	was, err := widenRender(prev)
	if err = cmp.Or(err, nowErr); err != nil {
		return false, false, err
	}
	adds, err := p.rolesAdd(prevGrants, nextGrants)
	if err != nil {
		return false, false, err
	}
	widen = widens(was, now, nextGrants, nextStrict) || adds
	return widen, widen && bundle.CompareForWindow(prevGrants, nextGrants) == bundle.WindowArms, nil
}

// rolesAdd is whether next's roles or root account give an account, a group or a sudo command that prev's lack. A role
// grant shows in no rendered line, so widens cannot see it.
func (p *Pipeline) rolesAdd(prev, next bundle.Grants) (bool, error) {
	was, err := accounts.NewWant(prev, p.cfg.Family)
	if err != nil {
		return false, err
	}
	now, err := accounts.NewWant(next, p.cfg.Family)
	if err != nil {
		return false, err
	}
	return now.Adds(was), nil
}

// arm keeps the running document in confirmed.json before it records the change, so that a crash between the 2 never
// leaves a record with nothing to revert to. A change that arrives while another waits joins its window and keeps its
// deadline, so a document with no window never confirms one the owner asked to confirm by hand.
func (p *Pipeline) arm(ctx context.Context, applied string, next verify.Applying, within time.Duration) (revert.Record, error) {
	now := p.boot()
	_, waits, err := p.guard.Read(ctx)
	if err != nil {
		return revert.Record{}, err
	}
	if !waits {
		if err := p.cfg.Store.KeepConfirmed(ctx, applied); err != nil {
			return revert.Record{}, err
		}
		if err := p.at("confirmed-kept"); err != nil {
			return revert.Record{}, err
		}
	}
	rec, err := p.guard.Arm(ctx, now, within, applied, next.Doc.Hash())
	if err != nil {
		return revert.Record{}, err
	}
	return rec, p.at("armed")
}

// boot is the boot clock's reading that the decision and the guard's check both take, so that they cannot disagree. A
// reading that fails is danger and the zero reading, so every change that waits is due and none is held past its span.
func (p *Pipeline) boot() platform.Boot {
	b, err := p.cfg.Boot()
	if err != nil {
		p.danger("the boot clock cannot be read, so a change that waits is due for its revert: " + err.Error())
		return platform.Boot{}
	}
	return b
}

// judge acts on the login probe's verdict on a swap. A refusal reverts an armed change, made due first so that a revert
// that fails is retried by the next run, and keeps an unarmed document with danger, since no record names it.
func (p *Pipeline) judge(ctx context.Context, armed bool, rec revert.Record, out *Outcome) error {
	judged, err := p.probe(ctx)
	switch {
	case !judged:
		return nil
	case errors.Is(err, loginprobe.ErrRefused) && armed:
		out.Applied, out.Armed = false, false
		return p.refuse(ctx)
	case errors.Is(err, loginprobe.ErrRefused):
		p.danger("the login probe refuses the live generation, which was not armed, so it stays: " + err.Error())
		return nil
	case err != nil:
		p.danger("the login probe could not judge the live generation: " + err.Error())
	}
	if armed && rec.Window == 0 {
		out.Armed = false
		if err := p.at("probed"); err != nil {
			return err
		}
		return p.confirm(ctx)
	}
	return nil
}

func (p *Pipeline) danger(lines ...string) {
	for _, l := range lines {
		if l != "" && !slices.Contains(p.report.Dangers, l) {
			p.report.Dangers = append(p.report.Dangers, l)
		}
	}
}

func (p *Pipeline) at(point string) error {
	if p.crash == nil {
		return nil
	}
	return p.crash(point)
}

// enforce ends the sessions that the applied state no longer admits, judging certificate expiry at the later of the time
// mark and the clock, since a stalled mark would let an expired certificate run on and ending a session only narrows. All
// connections share 1 deadline, and each run starts at a different connection, so slow ones never delay a revoked session
// for good.
func (p *Pipeline) enforce(ctx context.Context) error {
	_, err := p.judgeSessions(ctx)
	return err
}

// judgeSessions is enforce, and judged says whether it judged the sessions at all, which it cannot when the applied
// document or the record store cannot be read.
func (p *Pipeline) judgeSessions(ctx context.Context) (judged bool, _ error) {
	doc, ok, err := p.cfg.Store.Applied(ctx)
	if err != nil || !ok {
		return err == nil, err
	}
	g, err := grantsOf(doc)
	if err != nil {
		return false, err
	}
	// Under a double fault or a full set no render may use rev, but it still ends the sessions that it revokes, since ending
	// a session only narrows. A full set is a wait that its danger line reports, and no failure of the run.
	rev, rerr := verify.Revocations(ctx, p.cfg.Store, p.cfg.Generations, g, p.mark)
	p.quarantineLines(ctx, rev, rerr)
	if rerr != nil && !verify.NarrowsOnly(rerr) {
		return false, fmt.Errorf("apply: %w", rerr)
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(p.enforceTimeout, enforceBound))
	defer cancel()
	now := p.cfg.Clock()
	rep, err := sessions.Enforce(ctx, p.cfg.Processes, p.cfg.Logins, p.cfg.Killer, rev, uint64(max(p.mark.Unix(), now.Unix(), 0)), uint64(max(now.UnixNano(), 0)))
	p.report.Ended += rep.Ended
	p.danger(rep.Dangers...)
	if rerr != nil && !errors.Is(rerr, bundle.ErrRevokedFull) {
		err = errors.Join(fmt.Errorf("apply: %w", rerr), err)
	}
	return true, err
}

// quarantineLines gives 1 danger line for each stored record that does not load, and 1 more when the live revoked set
// cannot be read or a render's set would pass its bound. enforce reads the revocations in every run, so the lines repeat
// while the quarantine lasts and never drop out of view.
func (p *Pipeline) quarantineLines(ctx context.Context, rev bundle.Revoked, err error) {
	var fault *verify.DoubleFault
	switch {
	case errors.As(err, &fault):
		p.danger("the live generation's revoked set cannot be read while a record is quarantined, so the host keeps the live generation and its KRL and renders nothing new, a revert included: " +
			fault.Set.Error())
	case p.waitsWhileFull(err), p.full.met != nil:
		p.danger(p.fullLine(ctx, p.full.met))
	}
	for _, id := range rev.Quarantined() {
		p.danger(fmt.Sprintf("the record %s is quarantined, since its stored copy %s does not load, so every render revokes what the records that load revoke "+
			"and what the live generation revokes, each thing until its not_after passes, until a copy that loads replaces it or root removes that file",
			id, p.cfg.Store.RecordPath(id)))
	}
}
