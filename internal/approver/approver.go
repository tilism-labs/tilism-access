package approver

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/approver/v1/approverv1connect"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// maxPages is how many pages of pending requests a pass reads. A pass verifies each request it reads, so a coordinator
	// that pages without end, or floods the list, cannot hold a pass for longer than 5 pages of 100.
	maxPages    = 5
	callTimeout = 10 * time.Second
	maxLogged   = 1024
)

var (
	// ErrNoChecks is an approver made with no check. The owner's rules are required, because an approver that signs everything
	// its scope allows is a delegation with no local judgement.
	ErrNoChecks = errors.New("approver: at least 1 check is required")
	ErrNilInput = errors.New("approver: a state, a tenant, a key, a coordinator and a logger are required")

	// errMalformed is a page that the schema's Validate refuses. Its text is dropped, because it quotes the coordinator.
	errMalformed     = errors.New("the coordinator's answer is malformed")
	errMoreThanAPass = errors.New("approver: the coordinator has more pending requests than a pass reads")
)

// Coordinator is the part of ApproverService that a pass calls. The transport that the client is built on makes each call's
// token, so a pass holds no token, and a pass validates each page itself, so a transport need not.
type Coordinator interface {
	ListPending(context.Context, *approverv1.ListPendingRequest) (*approverv1.ListPendingResponse, error)
	Approve(context.Context, *approverv1.ApproveRequest) (*approverv1.ApproveResponse, error)
}

var _ Coordinator = approverv1connect.ApproverServiceClient(nil)

type Tally struct {
	Seen, Approved, Lost int
	Refused              map[string]int
}

// Approver decides the pending requests of 1 delegation, in passes. It is not safe for concurrent use.
type Approver struct {
	state  *State
	tenant string // the coordinator's tenant ID, which every request must name
	key    ssh.Signer
	coord  Coordinator
	checks []Check
	ci     *CIToken // the owner's CI check, nil for none, which spends after every other check and the signing
	log    *slog.Logger
	logged map[string]struct{}
}

// New makes the approver for the delegate key, the only key it uses, reading requests with the verifier that s holds; each
// request must name tenant. It refuses a nil or empty input with [ErrNilInput] and an empty list of checks with [ErrNoChecks].
// A request must pass every one of checks, in order, and then ci when it is not nil.
func New(s *State, tenant string, key ssh.Signer, c Coordinator, checks []Check, ci *CIToken, log *slog.Logger) (*Approver, error) {
	if s == nil || s.verify == nil || tenant == "" || key == nil || c == nil || log == nil {
		return nil, ErrNilInput
	}
	if len(checks) == 0 {
		return nil, ErrNoChecks
	}
	return &Approver{state: s, tenant: tenant, key: key, coord: c, checks: checks, ci: ci, log: log, logged: map[string]struct{}{}}, nil
}

// Pass runs 1 pass at now: it begins the state, reads and verifies the pending requests, uploads the certificates that a restart left
// pending ([State.Resume]), and decides each verified request that Resume did not settle. A refused request is not an error. After an
// [approvaljournal.ErrJournal] the approver must exit.
func (a *Approver) Pass(ctx context.Context, now time.Time) (Tally, error) {
	t := Tally{Refused: map[string]int{}}
	p, err := a.state.Begin(ctx, a.key.PublicKey(), now)
	if err != nil {
		return t, err
	}
	listed, err := a.list(ctx)
	if err != nil {
		return t, err
	}
	t.Seen = len(listed)
	reqs := a.verified(ctx, p.Head.Doc(), listed)
	if n := len(listed) - len(reqs); n > 0 {
		t.Refused[reasonUnverified] = n
	}

	resumed := map[string]answered{}
	if err := a.state.Resume(ctx, p, a.tenant, now, lookup(reqs), recordAnswers(a.upload, resumed)); errors.Is(err, approvaljournal.ErrJournal) {
		return t, err
	} else if err != nil {
		a.warnOnce("pending certificates stay journaled", err)
	}
	for _, req := range reqs {
		if err := ctx.Err(); err != nil {
			return t, err
		}
		if r, ok := resumed[req.ID]; ok {
			delete(resumed, req.ID) // a second listing of the ID is a replay
			if r.decision != "" {
				a.record(ctx, &t, req, r.result, r.took)
			}
			continue
		}
		started := time.Now()
		r, err := a.decide(ctx, p, req, now)
		if errors.Is(err, approvaljournal.ErrJournal) {
			return t, err
		} else if err != nil {
			a.warnOnce("a certificate is signed and not uploaded", fmt.Errorf("request %s: %w", req.ID, err))
			continue
		}
		a.record(ctx, &t, req, r, time.Since(started))
	}
	if t.Seen > 0 {
		a.log.Info("pass", slog.Int("seen", t.Seen), slog.Int("approved", t.Approved), slog.Int("lost", t.Lost), slog.Any("refused", t.Refused))
	}
	return t, nil
}

// list reads at most [maxPages] pages of pending requests and holds each page to the schema's Validate before anything reads
// it. A page that fails it ends the pass, and the transport's own Validate is not relied on.
func (a *Approver) list(ctx context.Context) ([]*ownerv1.AccessRequest, error) {
	var out []*ownerv1.AccessRequest
	var after *string
	for range maxPages {
		resp, err := call(ctx, "list pending", func(ctx context.Context) (*approverv1.ListPendingResponse, error) {
			return a.coord.ListPending(ctx, &approverv1.ListPendingRequest{After: after, Limit: ownerv1.MaxPage})
		})
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.Validate() != nil {
			return nil, fmt.Errorf("approver: list pending: %w", errMalformed)
		}
		out = append(out, resp.GetRequests()...)
		next := resp.GetNext()
		if next == "" {
			return out, nil
		}
		after = &next
	}
	a.warnOnce("pending requests are left unread", errMoreThanAPass)
	return out, nil
}

// call makes 1 call to the coordinator under [callTimeout]. A failure keeps the code of the answer and drops its message,
// which is the coordinator's text.
func call[T any](ctx context.Context, what string, f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	resp, err := f(ctx)
	if err != nil {
		return resp, fmt.Errorf("approver: %s: %w", what, connect.NewError(connect.CodeOf(err), ""))
	}
	return resp, nil
}

// verified returns the requests that some agent of d signed, in listing order. A (payload, signature) pair that the listing
// repeats is verified once, so that a coordinator cannot turn 1 valid request into a pass of ssh-keygen runs.
func (a *Approver) verified(ctx context.Context, d policydoc.Doc, listed []*ownerv1.AccessRequest) []agentdoc.Request {
	type pair [2]string
	type verdict struct {
		req agentdoc.Request
		ok  bool
	}
	seen := map[pair]verdict{}
	var out []agentdoc.Request
	for _, ar := range listed {
		payload, sig := ar.GetRequest().GetPayload(), ar.GetRequest().GetSig()
		v, done := seen[pair{string(payload), string(sig)}]
		if !done {
			v.req, v.ok = a.verifyByAny(ctx, d, payload, sig)
			seen[pair{string(payload), string(sig)}] = v
		}
		if v.ok {
			out = append(out, v.req)
		}
	}
	return out
}

// verifyByAny is the request that an agent of d signed. Only [sshsig.ErrCannotVerify] and [sshsig.ErrOpenSSHRefused] are the
// owner's to fix and are logged once with the request's hash; every other error is counted as unverified and not logged, so
// that no listing fills the log.
func (a *Approver) verifyByAny(ctx context.Context, d policydoc.Doc, payload, sig []byte) (agentdoc.Request, bool) {
	req, err := agentdoc.VerifyByAnyAgent(ctx, a.state.verify, d, a.tenant, payload, sig)
	if errors.Is(err, sshsig.ErrCannotVerify) || errors.Is(err, sshsig.ErrOpenSSHRefused) {
		a.warnOnce("a request could not be verified", fmt.Errorf("request %x: %w", sha256.Sum256(payload), err))
	}
	return req, err == nil
}

// lookup gives [State.Resume] the verified request of a certificate from this pass's listing, the first of an ID, which
// is the one that [Approver.decide] meets first.
func lookup(reqs []agentdoc.Request) Requests {
	return func(id string) (agentdoc.Request, error) {
		for _, r := range reqs {
			if r.ID == id {
				return r, nil
			}
		}
		return agentdoc.Request{}, errors.New("the listing holds no verified request with this ID")
	}
}
