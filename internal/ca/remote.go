package ca

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	coordclient "github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/ca/v1/cav1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// pollTimeout bounds a Poll, which the coordinator holds for up to 25 s.
	pollTimeout = 35 * time.Second
	// callTimeout bounds every other call. A read token is at least 60 s from its expiry when it is sent, so it bounds a
	// read well inside the token's life too.
	callTimeout = 30 * time.Second
	// readReuse is how long 1 read token is sent for 1 procedure, 240 s of its [readauth.Life] of 300, so that the
	// coordinator verifies about 1 signature for every 10 polls and never receives a token in its last minute.
	readReuse = 240 * time.Second
)

var _ RecordPages = (*Remote)(nil)

// Remote is the coordinator's CAService as the routine CA calls it, under the relay key, and is safe for concurrent use.
// A failed call keeps the Connect code of the answer and drops its message, which is the coordinator's text and no part
// of the CA's logs.
type Remote struct {
	read, call cav1connect.CAServiceClient
	relayKey   ssh.PublicKey
	obs        Observer
}

// DialRemote makes the clients of the service s for tenant, signing with the relay key at the clock now through
// [coordclient.NewClient], which refuses a tenant that is not a lower-case UUID.
func DialRemote(s *svc.Service, tenant string, key ssh.Signer, now func() time.Time) (*Remote, error) {
	if key == nil || now == nil {
		return nil, errors.New("ca: a remote needs a relay key and a clock")
	}
	reads := &readTokens{key: key, now: now, held: map[readTokenFor]readToken{}}
	readc, err := coordclient.NewClient(s, tenant, readauth.Header, reads.sign)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	callc, err := coordclient.NewClient(s, tenant, readauth.CallHeader, func(aud, proc string, body []byte) (string, error) {
		return readauth.MakeCall(key, aud, proc, body, now())
	})
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return &Remote{read: cav1connect.NewCAServiceClient(readc), call: cav1connect.NewCAServiceClient(callc), relayKey: key.PublicKey(), obs: NopObserver{}}, nil
}

// WithObserver makes r report the result of each Lease, Poll and PostResult to o, and returns r. Call it before r is
// used, and not while a call is in flight.
func (r *Remote) WithObserver(o Observer) *Remote {
	r.obs = observerOr(o)
	return r
}

// Fetch is the follower's [policydoc.Fetch]: the stored policy of a version, and ok false when the coordinator holds none.
// A reply with no document is an error, because only a request with an if_not may get one.
func (r *Remote) Fetch(ctx context.Context, version uint64) (policydoc.Signed, bool, error) {
	return r.getPolicy(ctx, &cav1.CAServiceGetPolicyRequest{Version: &version}, version)
}

// FetchHead returns the coordinator's head, and ok false when it holds none, for a CA that takes its anchor from its first
// head.
func (r *Remote) FetchHead(ctx context.Context) (policydoc.Signed, bool, error) {
	return r.getPolicy(ctx, &cav1.CAServiceGetPolicyRequest{}, 0)
}

func (r *Remote) getPolicy(ctx context.Context, req *cav1.CAServiceGetPolicyRequest, version uint64) (policydoc.Signed, bool, error) {
	resp, err := call(ctx, "get policy", callTimeout, func(ctx context.Context) (*cav1.CAServiceGetPolicyResponse, error) {
		return r.read.GetPolicy(ctx, req)
	})
	switch {
	case connect.CodeOf(err) == connect.CodeNotFound:
		return policydoc.Signed{}, false, nil
	case err != nil:
		return policydoc.Signed{}, false, err
	case resp.GetPolicy() == nil:
		return policydoc.Signed{}, false, fmt.Errorf("ca: get policy %d: the answer holds no document", version)
	}
	return policydoc.Signed{Doc: resp.GetPolicy().GetObject(), Sigs: resp.GetPolicy().GetSigs()}, true, nil
}

func (r *Remote) GetRecords(ctx context.Context, after string) ([]*commonv1.Entry, error) {
	req := &cav1.GetRecordsRequest{}
	if after != "" {
		req.After = &after
	}
	resp, err := call(ctx, "get records", callTimeout, func(ctx context.Context) (*cav1.GetRecordsResponse, error) {
		return r.read.GetRecords(ctx, req)
	})
	return resp.GetEntries(), err
}

func (r *Remote) lease(ctx context.Context, req *cav1.LeaseRequest) error {
	_, err := call(ctx, "lease", callTimeout, func(ctx context.Context) (*cav1.LeaseResponse, error) { return r.call.Lease(ctx, req) })
	r.obs.Called(ProcLease, codeOf(err))
	return err
}

func (r *Remote) poll(ctx context.Context, leaseID string) (*cav1.PollResponse, error) {
	resp, err := call(ctx, "poll", pollTimeout, func(ctx context.Context) (*cav1.PollResponse, error) {
		return r.read.Poll(ctx, &cav1.PollRequest{LeaseId: leaseID})
	})
	r.obs.Called(ProcPoll, codeOf(err))
	return resp, err
}

func (r *Remote) post(ctx context.Context, req *cav1.PostResultRequest) error {
	_, err := call(ctx, "post the result", callTimeout, func(ctx context.Context) (*cav1.PostResultResponse, error) {
		return r.call.PostResult(ctx, req)
	})
	r.obs.Called(ProcPostResult, codeOf(err))
	return err
}

// call makes 1 call under timeout, and keeps only the code of a failure.
func call[T any](ctx context.Context, what string, timeout time.Duration, f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := f(ctx)
	if err != nil {
		return resp, fmt.Errorf("ca: %s: %w", what, connect.NewError(connect.CodeOf(err), ""))
	}
	return resp, nil
}

// readTokens hands out 1 [readauth.Make] token per audience and procedure for [readReuse] from its issue time. It makes
// a new one after that or once the clock has stepped back past the issue time.
type readTokens struct {
	key  ssh.Signer
	now  func() time.Time
	mu   sync.Mutex
	held map[readTokenFor]readToken
}

type readTokenFor struct{ aud, proc string }

type readToken struct {
	value  string
	issued time.Time
}

func (t *readTokens) sign(aud, proc string, _ []byte) (string, error) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	k := readTokenFor{aud, proc}
	if h, ok := t.held[k]; ok {
		if age := now.Sub(h.issued); age >= 0 && age < readReuse {
			return h.value, nil
		}
	}
	v, err := readauth.Make(t.key, aud, proc, now)
	if err != nil {
		return "", err
	}
	t.held[k] = readToken{value: v, issued: now}
	return v, nil
}
