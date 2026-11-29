package apply

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/delegateconf"
	"github.com/tilism-labs/tilism-access/internal/host/delegatekey"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/signedjournal"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/tpmkey"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// signStep signs the requests that pass with the host's delegate key, journals them, and then makes outbox/approvals.json
// the journal's certificates, so a certificate reaches sync only once it is journaled. A run whose inbox step failed
// refuses its requests, since a revocation drained this run may not be rendered. A fault is a danger line and not an error
// of the run.
func (p *Pipeline) signStep(ctx context.Context, in *Inbox, inboxFailed bool) error {
	if in == nil || in.Pushed != nil {
		return nil
	}
	requests := p.requests
	p.requests = nil
	j, err := p.cfg.Store.Signed(ctx)
	if err != nil {
		p.signFault(err)
		return nil
	}
	j, dropped := j.Compact(uint64(p.mark.Unix())) //nolint:gosec // G115: the mark is at most 2^53-1
	added := 0
	switch {
	case len(requests) == 0:
	case inboxFailed:
		p.refuseRun(len(requests), &verify.SignRefused{Code: verify.CodeRevoked, Why: "the run's inbox step failed"})
	default:
		j, added = p.signRequests(ctx, requests, j)
	}
	if dropped || added > 0 {
		if err := p.cfg.Store.SetSigned(ctx, j); err != nil {
			p.danger("the journal of signed requests was not written, so approvals.json waits for the next run: " + err.Error())
			return nil //nolint:nilerr // a signer fault is danger and not an error of the run
		}
		if err := p.at("signed-journaled"); err != nil {
			return err
		}
	}
	return p.writeApprovals(in.From, j.Approvals())
}

// writeApprovals makes outbox/approvals.json want, and writes nothing when the file holds want already. A write that fails
// is a danger line, and the next run compares again.
func (p *Pipeline) writeApprovals(t *hostspool.Transport, want spool.Approvals) error {
	have, err := t.Approvals()
	switch {
	case errors.Is(err, fs.ErrNotExist) && len(want.Entries) == 0:
		return nil
	case err == nil && slices.EqualFunc(have.Entries, want.Entries, func(a, b spool.Approval) bool {
		return a.ID == b.ID && bytes.Equal(a.Cert, b.Cert)
	}):
		return nil
	}
	if err := t.WriteApprovals(want); err != nil {
		p.danger("approvals.json was not written, so sync serves the certificates of the file before it until a run writes it: " + err.Error())
		return nil //nolint:nilerr // a signer fault is danger and not an error of the run
	}
	return p.at("approvals-written")
}

// signRequests judges requests in order and adds each certificate to j as soon as it is signed, so a request held twice
// is stale the second time. It judges no request once the run is RunBudget old, so a slow TPM never holds the state lock
// much past the budget.
func (p *Pipeline) signRequests(ctx context.Context, requests []verify.Signed, j signedjournal.Journal) (_ signedjournal.Journal, added int) {
	if !p.budgetLeft(len(requests)) {
		return j, 0
	}
	clock := p.cfg.Clock()
	checks, ok := p.localChecks(len(requests))
	if !ok {
		return j, 0
	}
	facts, keys, err := p.delegateFacts(ctx, clock)
	if err != nil {
		p.signFault(err)
		return j, 0
	}
	d, err := verify.Gate(facts)
	if why := asRefusal(err); why != nil {
		p.refuseRun(len(requests), why)
		return j, 0
	}
	if err != nil {
		p.signFault(err)
		return j, 0
	}
	verified, ok := p.verifyRequests(ctx, d, requests)
	if !ok {
		return j, 0
	}
	reach, err := p.rootReach(ctx, facts.Applied, verified)
	if err != nil {
		p.signFault(err)
		return j, 0
	}
	// The scan may take up to scanBound, so the budget is read again before the TPM's first call.
	if len(verified) == 0 || !p.budgetLeft(len(verified)) {
		return j, 0
	}
	key, err := p.loadKey(ctx, keys, d.Key())
	if err != nil {
		p.signFault(err)
		return j, 0
	}
	defer func() {
		if err := key.Close(); err != nil {
			p.danger("the host's delegate key was not closed in the TPM, which frees it when apply exits: " + err.Error())
		}
	}()
	s := signing{d: d, head: facts.Head.Doc(), checks: checks, key: key, clock: clock, reach: reach, live: liveQuery{
		krl:  func(keys [][]byte) ([]bool, error) { return p.cfg.LiveKRL(ctx, keys) },
		gens: p.cfg.Generations,
	}}
	for i, req := range verified {
		if !p.budgetLeft(len(verified) - i) {
			break
		}
		// A full journal refuses a new request rather than drop an entry early, and is checked first so that the TPM
		// signs nothing that could not be kept.
		if len(j.Entries) >= signedjournal.MaxEntries {
			p.refuseRun(len(verified)-i, &verify.SignRefused{Code: verify.CodeJournalFull, Why: "the journal of signed requests is full"})
			break
		}
		cert, jerr := s.judge(ctx, req, j)
		switch why := asRefusal(jerr); {
		case why != nil:
			p.signLine("request %s: refused %s: %s", req.ID, why.Code, why.Why)
			continue
		case jerr != nil:
			p.signFault(jerr)
			return j, added
		}
		next, jerr := j.Add(signedjournal.Entry{Cert: cert.Marshal(), ID: req.ID, TS: req.TS})
		if jerr != nil {
			p.signFault(jerr)
			return j, added
		}
		j, added = next, added+1
		p.signLine("request %s: signed, serial %d", req.ID, cert.Serial)
	}
	return j, added
}

func (p *Pipeline) budgetLeft(n int) bool {
	if !p.budgetSpent() {
		return true
	}
	p.signLine("requests: %d wait for a later run, since this run is at least %v old (RunBudget)", n, RunBudget)
	return false
}

// verifyRequests returns the requests that pass check 3. A request that fails is refused in 1 line that names it by its
// payload's hash and by nothing that it says, and a verifier that did not run is a fault (false).
func (p *Pipeline) verifyRequests(ctx context.Context, d verify.Delegate, requests []verify.Signed) ([]agentdoc.Request, bool) {
	verified := make([]agentdoc.Request, 0, len(requests))
	for _, r := range requests {
		req, err := d.Request(ctx, p.cfg.Verifier, r.Raw, r.Sigs[0])
		switch why := asRefusal(err); {
		case why != nil:
			p.signLine("request sha256:%x: refused %s", sha256.Sum256(r.Raw), why.Code)
		case err != nil:
			p.signFault(err)
			return nil, false
		default:
			verified = append(verified, req)
		}
	}
	return verified, true
}

// rootReach scans the accounts of the requests that force no command, since an account that joined sudo or docker after
// its line was rendered reaches root, and a delegate must not open a shell there.
func (p *Pipeline) rootReach(ctx context.Context, applied bundle.Parsed, requests []agentdoc.Request) (rootreach.Result, error) {
	var accounts []string
	for _, r := range requests {
		if r.Command == "" {
			accounts = append(accounts, r.Account)
		}
	}
	if len(accounts) == 0 {
		return rootreach.Result{}, nil
	}
	g, err := grantsOf(applied)
	if err != nil {
		return rootreach.Result{}, err
	}
	slices.Sort(accounts)
	scanCtx, cancel := context.WithTimeout(ctx, cmp.Or(p.scanTimeout, scanBound))
	defer cancel()
	reach, err := p.cfg.RootReach.Scan(scanCtx, slices.Compact(accounts), roleSudo(g))
	if err != nil {
		return rootreach.Result{}, fmt.Errorf("apply: the accounts that reach root: %w", err)
	}
	return reach, nil
}

// localChecks returns delegate.json's checks, and false when the host has no delegate.json it can use, which refuses
// every request of the run with no_config.
func (p *Pipeline) localChecks(requests int) ([]delegatecheck.Check, bool) {
	cfg, err := delegateconf.Load(p.cfg.Etc)
	var checks []delegatecheck.Check
	if err == nil {
		checks, err = delegatecheck.Checks(cfg)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		p.refuseRun(requests, &verify.SignRefused{Code: verify.CodeNoConfig, Why: "the host has no " + delegateconf.Name})
		return nil, false
	case err != nil:
		p.refuseRun(requests, &verify.SignRefused{Code: verify.CodeNoConfig, Why: delegateconf.Name + " cannot be used"})
		p.danger(fmt.Sprintf("the host signs no request, since %s cannot be used: %v", delegateconf.Name, err))
		return nil, false
	}
	return checks, true
}

// delegateFacts reads what verify.Gate checks from the host's own state, with the host's delegate keys. A read that fails
// is an error, and so is a live `taken` that does not parse.
func (p *Pipeline) delegateFacts(ctx context.Context, clock time.Time) (f verify.DelegateFacts, keys delegatekey.Set, err error) {
	f = verify.DelegateFacts{Clock: clock, Mark: p.mark, Family: p.cfg.Family}
	en, err := p.cfg.Store.Enrolment(ctx)
	if err != nil {
		return f, keys, err
	}
	f.Tenant, f.Server = en.Tenant, en.Server
	version, err := p.followerHead(ctx, &f)
	if err != nil {
		return f, keys, err
	}
	marker, hasMarker, err := p.cfg.Store.PolicyMarker(ctx)
	if err != nil {
		return f, keys, err
	}
	f.MarkerAllows = hasMarker && marker.Allows(version)
	if f.Applied, f.AppliedOK, err = p.cfg.Store.Applied(ctx); err != nil {
		return f, keys, err
	}
	if keys, _, err = p.cfg.Store.DelegateKeys(ctx); err != nil {
		return f, keys, err
	}
	f.Held = keys.Pubs()
	if f.Sync, err = p.syncMarks(ctx); err != nil {
		return f, keys, err
	}
	f.Live, err = p.liveRender(ctx)
	return f, keys, err
}

// followerHead fills f's head from a follower over the host's record, fetching nothing, and returns the version the
// follower holds, expired or not, or 0 for none. A record that the follower refuses is an error.
func (p *Pipeline) followerHead(ctx context.Context, f *verify.DelegateFacts) (uint64, error) {
	store := p.cfg.Store.Follower()
	if _, ok, err := store.Load(ctx); err != nil || !ok {
		return 0, err
	}
	follower, err := policydoc.NewFollower(ctx, p.cfg.Verifier, noFetch, store)
	if err != nil {
		return 0, err
	}
	f.Head, f.HeadOK, f.HeadErr = follower.Head(f.Clock)
	held, ok := follower.Held()
	if !ok {
		return 0, nil
	}
	return held.Doc().Version, nil
}

func noFetch(context.Context, uint64) (policydoc.Signed, bool, error) {
	return policydoc.Signed{}, false, nil
}

func (p *Pipeline) syncMarks(ctx context.Context) (verify.SyncMarks, error) {
	last, _, err := p.cfg.Store.LastVerifiedSync(ctx)
	if err != nil {
		return verify.SyncMarks{}, err
	}
	first, err := p.cfg.Store.FirstSyncApply(ctx)
	return verify.SyncMarks{LastVerifiedSync: last, FirstSyncApply: first}, err
}

// liveRender is what the live generation says about itself for check 11. Its `taken` file is read to 1 byte over its cap
// so that a longer one does not parse.
func (p *Pipeline) liveRender(ctx context.Context) (l verify.LiveRender, err error) {
	if l.Document, err = p.cfg.Generations.LiveDocument(); err != nil {
		return l, err
	}
	if l.Unrendered, err = p.cfg.Store.Unrendered(ctx); err != nil {
		return l, err
	}
	if _, l.Readmitting, err = p.cfg.Store.Readmitting(ctx); err != nil {
		return l, err
	}
	if _, _, l.StageLive, err = p.liveStage(ctx); err != nil {
		return l, err
	}
	raw, ok, err := p.cfg.Generations.LiveFile(render.TakenFile, render.MaxTaken+1)
	if err != nil || !ok {
		return l, err
	}
	l.TakenOK = true
	l.Taken, err = render.ParseTaken(raw)
	return l, err
}

// loadKey loads the key of keys whose public key is want. The caller closes it.
func (p *Pipeline) loadKey(ctx context.Context, keys delegatekey.Set, want ssh.PublicKey) (*tpmkey.Key, error) {
	i := slices.IndexFunc(keys.Keys, func(k delegatekey.Kept) bool {
		pub, err := names.KeyLine(k.Pub)
		return err == nil && bytes.Equal(pub.Marshal(), want.Marshal())
	})
	if i < 0 {
		return nil, errors.New("apply: the host's delegate keys hold none that is the delegation's key")
	}
	blob, err := keys.Keys[i].Parsed()
	if err != nil {
		return nil, fmt.Errorf("apply: the delegation's key: %w", err)
	}
	return tpmkey.Load(ctx, p.cfg.TPM, blob)
}

type signing struct {
	d      verify.Delegate
	head   policydoc.Doc
	checks []delegatecheck.Check
	key    *tpmkey.Key
	clock  time.Time
	reach  rootreach.Result
	live   verify.LiveQuery
}

// judge signs req, a request that check 3 verified, with the delegate key once every check passes. A refusal is a
// *verify.SignRefused, and a certificate that the delegation does not accept is a fault, since the TPM signed it.
func (s signing) judge(ctx context.Context, req agentdoc.Request, j signedjournal.Journal) (*ssh.Certificate, error) {
	cert, err := s.d.Judge(req, j.Has)
	if err != nil {
		return nil, err
	}
	// Built as the approver builds its query, so that delegate.json's rules read a request as the approver's do.
	q := delegatecheck.Query{ID: req.ID, Agent: req.Agent, Host: req.Host, Account: req.Account, Command: req.Command,
		TTL: time.Duration(req.TTL) * time.Second, Doc: s.head, Now: s.clock} //nolint:gosec // DecodeRequest holds ttl_s to policydoc.MinTTL..MaxTTL
	if err := delegatecheck.RunChecks(ctx, s.checks, q); err != nil {
		return nil, &verify.SignRefused{Code: verify.CodeRule, Why: err.Error()}
	}
	if why := s.reachesRoot(req); why != "" {
		return nil, &verify.SignRefused{Code: verify.CodeScope, Why: "the request forces no command, and " + why}
	}
	if err := cert.SignCert(rand.Reader, s.key); err != nil {
		return nil, fmt.Errorf("apply: the TPM did not sign: %w", err)
	}
	if err := approval.CheckDelegateCert(s.head, s.d.Tenant(), s.d.ID(), req, cert, s.clock); err != nil {
		return nil, fmt.Errorf("apply: the TPM signed a certificate that its delegation does not accept: %w", err)
	}
	if err := s.d.Revoked(cert, req, s.live); err != nil {
		return nil, err
	}
	return cert, nil
}

// reachesRoot is why the scan counts the account of req as reaching root, and "" for a request with a command or an
// account that the scan cleared. A scan that was cut counts every account.
func (s signing) reachesRoot(req agentdoc.Request) string {
	if req.Command != "" {
		return ""
	}
	if s.reach.Cut {
		return "the scan of the accounts that reach root did not finish"
	}
	for _, seed := range s.reach.Seeds {
		if seed.Account == req.Account {
			return fmt.Sprintf("account %s reaches root on this host: %s", req.Account, seed.Reason)
		}
	}
	return ""
}

// liveQuery is verify.LiveQuery over the live generation. An account's keys file is read to 1 byte over render.MaxKeysFile
// so that HasBoundedLine refuses a longer one, and only 1 is held at a time.
type liveQuery struct {
	krl  func(keys [][]byte) ([]bool, error)
	gens *generation.Store
}

func (q liveQuery) KRL(keys [][]byte) ([]bool, error) { return q.krl(keys) }

func (q liveQuery) KeysFile(account string) ([]byte, error) {
	b, _, err := q.gens.LiveFile(path.Join(render.KeysDir, account), render.MaxKeysFile+1)
	return b, err
}

func asRefusal(err error) *verify.SignRefused {
	var why *verify.SignRefused
	if errors.As(err, &why) {
		return why
	}
	return nil
}

func (p *Pipeline) refuseRun(n int, why *verify.SignRefused) {
	p.signLine("requests: %d refused %s: %s", n, why.Code, why.Why)
}

func (p *Pipeline) signLine(format string, args ...any) {
	p.report.Signings = append(p.report.Signings, fmt.Sprintf(format, args...))
}

// signFault is the danger line of a fault of the signer step, after which the run signs nothing more.
func (p *Pipeline) signFault(err error) {
	p.danger("the host signs no more requests in this run, and they stay pending for the owner: " + err.Error())
}
