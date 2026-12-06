package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	coordclient "github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/ca/v1/cav1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	protowire "github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/routinecert"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeJob struct {
	job    *cav1.Job
	ask    agentdoc.Ask
	result *cav1.PostResultRequest
}

type fakeLease struct {
	id    string
	until time.Time
}

type fakeCoordinator struct {
	cav1connect.UnimplementedCAServiceHandler
	service        *svc.Service
	clock          *fakeClock
	onPoll, onPost func(c *fakeCoordinator)

	mu       sync.Mutex
	docs     []policydoc.Signed
	heads    []policydoc.Doc
	pollHead *headRef
	jobs     []*fakeJob
	lease    fakeLease
	spent    map[string]bool
	polls    int
	leases   int
	leaseReq []*cav1.LeaseRequest
	posts    []string
}

func newFakeCoordinator(t *testing.T, clock *fakeClock, jobs ...*fakeJob) *fakeCoordinator {
	t.Helper()
	c := &fakeCoordinator{clock: clock, jobs: jobs, spent: map[string]bool{}}
	if err := c.publish(headDoc()); err != nil {
		t.Fatal(err)
	}
	server := protowire.NewServer()
	cav1connect.RegisterCAServiceHandler(server.Connect(), c)
	next, err := protowire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	verifier := newVerifier(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = c.checkToken(r, body, verifier)
		}
		if err != nil {
			http.Error(w, "the token is not good", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	if c.service, err = svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", ""); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *fakeCoordinator) publish(d policydoc.Doc) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	d.Version = uint64(len(c.docs) + 1)
	if len(c.docs) > 0 {
		d.Previous = policydoc.Hash(c.docs[len(c.docs)-1].Doc)
	}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		return err
	}
	sig, err := sshsig.Sign(signerN(adminKey), policydoc.Namespace, raw)
	if err != nil {
		return err
	}
	c.docs, c.heads = append(c.docs, policydoc.Signed{Doc: raw, Sigs: [][]byte{sig}}), append(c.heads, d)
	return nil
}

func (c *fakeCoordinator) anchor() policydoc.Anchor {
	c.mu.Lock()
	defer c.mu.Unlock()
	return policydoc.Anchor{Keys: []string{keyLine(adminKey)}, Threshold: 1, Version: 1, Hash: policydoc.Hash(c.docs[0].Doc)}
}

func (c *fakeCoordinator) checkToken(r *http.Request, body []byte, v readauth.Verifier) error {
	key := signerN(relayKey).PublicKey()
	expect := readauth.Expect{Tenant: r.Header.Get(coordclient.TenantHeader), Services: []*svc.Service{c.service}, Procedure: r.URL.Path, Now: c.clock.now()}
	if expect.Tenant != tenant {
		return fmt.Errorf("the tenant header is %q", expect.Tenant)
	}
	lease := strings.HasSuffix(r.URL.Path, "/Lease")
	if !lease && !strings.HasSuffix(r.URL.Path, "/PostResult") {
		tok, err := readauth.Parse(r.Header.Get(readauth.Header))
		if err != nil {
			return err
		}
		if err := tok.Check(expect); err != nil {
			return err
		}
		_, err = tok.Verify(r.Context(), v, key)
		return err
	}
	tok, err := readauth.ParseCall(r.Header.Get(readauth.CallHeader))
	if err != nil {
		return err
	}
	if err := tok.Check(expect); err != nil {
		return err
	}
	if _, err := tok.Verify(r.Context(), v, key); err != nil {
		return err
	}
	spend, err := tok.CheckBody(body, key)
	if err != nil || !lease {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.spent[spend] {
		return fmt.Errorf("the Lease token %s is spent", spend)
	}
	c.spent[spend] = true
	return nil
}

func (c *fakeCoordinator) live(id string) bool {
	return c.lease.id == id && c.clock.now().Before(c.lease.until)
}

func (c *fakeCoordinator) takeLease(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lease = fakeLease{id: id, until: c.clock.now().Add(time.Minute)}
}

func (c *fakeCoordinator) Lease(_ context.Context, r *cav1.LeaseRequest) (*cav1.LeaseResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lease.id != r.GetLeaseId() && c.live(c.lease.id) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "")
	}
	c.lease = fakeLease{id: r.GetLeaseId(), until: c.clock.now().Add(time.Minute)}
	c.leases++
	c.leaseReq = append(c.leaseReq, r)
	return &cav1.LeaseResponse{}, nil
}

func (c *fakeCoordinator) GetPolicy(_ context.Context, r *cav1.CAServiceGetPolicyRequest) (*cav1.CAServiceGetPolicyResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	version := r.GetVersion()
	if r.Version == nil {
		version = uint64(len(c.docs))
	}
	if version < 1 || version > uint64(len(c.docs)) {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	d := c.docs[version-1]
	return &cav1.CAServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: d.Doc, Sigs: d.Sigs}}, nil
}

func (c *fakeCoordinator) Poll(_ context.Context, r *cav1.PollRequest) (*cav1.PollResponse, error) {
	if c.onPoll != nil {
		c.onPoll(c)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.polls++
	if !c.live(r.GetLeaseId()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "")
	}
	head := headRef{uint64(len(c.docs)), policydoc.Hash(c.docs[len(c.docs)-1].Doc)}
	if c.pollHead != nil {
		head = *c.pollHead
	}
	resp := &cav1.PollResponse{PolicyVersion: &head.version, PolicyHash: &head.hash}
	for _, j := range c.jobs {
		if j.result == nil {
			resp.Jobs = append(resp.Jobs, j.job)
		}
	}
	if len(resp.Jobs) > 0 && resp.Jobs[0].GetBind() != nil {
		// The vendor tenant has no policy, and a poll with bind jobs names none.
		resp.PolicyVersion, resp.PolicyHash = nil, nil
	}
	return resp, nil
}

func (c *fakeCoordinator) PostResult(_ context.Context, r *cav1.PostResultRequest) (*cav1.PostResultResponse, error) {
	if c.onPost != nil {
		c.onPost(c)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.post(r)
	outcome := "accepted"
	if err != nil {
		outcome = connect.CodeOf(err).String()
	}
	c.posts = append(c.posts, outcome)
	return &cav1.PostResultResponse{}, err
}

func (c *fakeCoordinator) post(r *cav1.PostResultRequest) error {
	if !c.live(r.GetLeaseId()) {
		return connect.NewError(connect.CodeFailedPrecondition, "")
	}
	var j *fakeJob
	for _, k := range c.jobs {
		if k.job.GetKey() == r.GetKey() {
			j = k
		}
	}
	switch {
	case j == nil:
		return connect.NewError(connect.CodeNotFound, "")
	case j.result != nil && !bytes.Equal(j.result.GetCert(), r.GetCert()):
		return connect.NewError(connect.CodeAlreadyExists, "")
	}
	if r.GetCert() != nil {
		head := len(c.docs)
		if r.GetPolicyVersion() != uint64(head) || r.GetPolicyHash() != policydoc.Hash(c.docs[head-1].Doc) {
			return connect.NewError(connect.CodeInvalidArgument, "the certificate names another head than the stored one")
		}
		if err := checkCert(c.heads[head-1], j.ask, r.GetCert(), c.clock.now()); err != nil {
			return connect.NewError(connect.CodeInvalidArgument, err.Error())
		}
	}
	j.result = r
	return nil
}

func checkCert(d policydoc.Doc, ask agentdoc.Ask, raw []byte, now time.Time) error {
	k, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return err
	}
	cert, ok := k.(*ssh.Certificate)
	if !ok {
		return fmt.Errorf("a %s is no certificate", k.Type())
	}
	return routinecert.Check(d, tenant, ask, cert, now)
}

type fakeView struct {
	polls, leases int
	posts         []string
	certs         [][]byte
	versions      []uint64
}

func (c *fakeCoordinator) view() fakeView {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := fakeView{polls: c.polls, leases: c.leases, posts: append([]string(nil), c.posts...)}
	for _, j := range c.jobs {
		if j.result.GetCert() != nil {
			v.certs = append(v.certs, j.result.GetCert())
			v.versions = append(v.versions, j.result.GetPolicyVersion())
		}
	}
	return v
}

func askJob(t *testing.T, a agentdoc.Ask) *fakeJob {
	t.Helper()
	job := mustJob(t, a, agentM, a.Agent)
	key := fmt.Sprintf("sha256:%x", sha256.Sum256(job.GetAsk().GetPayload()))
	return &fakeJob{job: &cav1.Job{Key: key, Work: &cav1.Job_Ask{Ask: job}}, ask: a}
}
