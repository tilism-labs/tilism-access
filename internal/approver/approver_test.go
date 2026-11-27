package approver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	approverv1 "github.com/tilism-labs/tilism-access/pkg/proto/approver/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type checkFunc func(Query) error

func (f checkFunc) Check(_ context.Context, q Query) error { return f(q) }

var allow = checkFunc(func(Query) error { return nil })

type fakeCoordinator struct {
	pages    [][]*ownerv1.AccessRequest
	listed   int
	answer   func(*approverv1.ApproveRequest) (*approverv1.ApproveResponse, error)
	approved []*approverv1.ApproveRequest
	noAnswer bool
}

func (f *fakeCoordinator) ListPending(_ context.Context, r *approverv1.ListPendingRequest) (*approverv1.ListPendingResponse, error) {
	if f.noAnswer {
		return nil, nil
	}
	page := 0
	if r.After != nil {
		page, _ = strconv.Atoi(*r.After)
	}
	f.listed++
	resp := &approverv1.ListPendingResponse{Requests: f.pages[page]}
	if page+1 < len(f.pages) {
		next := strconv.Itoa(page + 1)
		resp.Next = &next
	}
	return resp, nil
}

func (f *fakeCoordinator) Approve(_ context.Context, r *approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) {
	f.approved = append(f.approved, r)
	if f.answer == nil {
		return stored(), nil
	}
	return f.answer(r)
}

func stored() *approverv1.ApproveResponse {
	return &approverv1.ApproveResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
}

func refusedWith(r ownerv1.Refusal) *approverv1.ApproveResponse {
	return &approverv1.ApproveResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &r}
}

type countingVerifier struct {
	sigdoc.Verifier
	calls int
	err   error
}

func (c *countingVerifier) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	if namespace == agentdoc.NamespaceRequest {
		c.calls++
		if c.err != nil {
			return sshsig.Verified{}, c.err
		}
	}
	return c.Verifier.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

type rig struct {
	t        *testing.T
	dir      string
	policy   *coordinator
	co       *fakeCoordinator
	verifier *countingVerifier
	logs     bytes.Buffer
	ci       *CIToken
	a        *Approver
}

func newRig(t *testing.T, edit func(*policydoc.Doc), checks []Check, listed ...*ownerv1.AccessRequest) *rig {
	t.Helper()
	if edit == nil {
		edit = unchanged
	}
	docs := chain(t, edit)
	r := &rig{t: t, dir: seed(t, anchorOf(docs)), policy: &coordinator{docs: docs}, co: &fakeCoordinator{pages: [][]*ownerv1.AccessRequest{listed}}}
	r.verifier = &countingVerifier{Verifier: newVerifier(t)}
	r.start(epoch, checks)
	return r
}

func (r *rig) start(at time.Time, checks []Check) {
	r.t.Helper()
	a, err := New(openStateWith(r.t, r.dir, r.verifier, r.policy, at), tenant, signerN(3), r.co, checks, r.ci, slog.New(slog.NewJSONHandler(&r.logs, nil)))
	if err != nil {
		r.t.Fatal(err)
	}
	r.a = a
}

func (r *rig) restart(at time.Time, checks []Check) {
	r.t.Helper()
	if err := r.a.state.Close(); err != nil {
		r.t.Fatal(err)
	}
	r.start(at, checks)
}

func (r *rig) pass(at time.Time) Tally {
	r.t.Helper()
	tally, err := r.a.Pass(r.t.Context(), at)
	if err != nil {
		r.t.Fatalf("Pass: %v", err)
	}
	return tally
}

func wire(t *testing.T, signer ssh.Signer, r agentdoc.Request) *ownerv1.AccessRequest {
	t.Helper()
	payload, err := canon.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return signedWire(t, signer, payload)
}

func signedWire(t *testing.T, signer ssh.Signer, payload []byte) *ownerv1.AccessRequest {
	t.Helper()
	sig, err := sshsig.Sign(signer, agentdoc.NamespaceRequest, payload)
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.AccessRequest{Request: &commonv1.Signed{Payload: payload, Sig: sig}, State: ownerv1.RequestState_REQUEST_STATE_DENIED}
}

func tsOf(t time.Time) uint64 { return uint64(t.Unix()) } //nolint:gosec // a fixed positive time

func agentM(t *testing.T, edit func(*agentdoc.Request)) *ownerv1.AccessRequest {
	t.Helper()
	r := request(t, epoch, 1800)
	if edit != nil {
		edit(&r)
	}
	return wire(t, signerN(1), r)
}

func TestPassApprovesWithTheCertificateThatThePolicyAndTheRequestGive(t *testing.T) {
	const from = "192.0.2.0/24"
	var asked []Query
	record := checkFunc(func(q Query) error { asked = append(asked, q); return nil })
	r := newRig(t, func(d *policydoc.Doc) {
		d.Agents = entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(1), From: from}})
	}, []Check{record}, agentM(t, nil))
	tally := r.pass(epoch)

	if tally.Approved != 1 || len(r.co.approved) != 1 || r.co.approved[0].Id != reqID {
		t.Fatalf("approved %d, uploaded %d; want 1 certificate for %s", tally.Approved, len(r.co.approved), reqID)
	}
	pub, err := ssh.ParsePublicKey(r.co.approved[0].Cert)
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("the upload is a %T; want a certificate", pub)
	}
	if !slices.Equal(cert.ValidPrincipals, []string{"deploy@s1"}) || cert.CriticalOptions["source-address"] != from ||
		!bytes.Equal(cert.Key.Marshal(), signerN(1).PublicKey().Marshal()) || !bytes.Equal(cert.SignatureKey.Marshal(), signerN(3).PublicKey().Marshal()) {
		t.Errorf("certificate = principals %v, source %q; want deploy@s1, %s, agent-m's key, signed by the delegate", cert.ValidPrincipals, cert.CriticalOptions["source-address"], from)
	}
	want := Query{ID: reqID, Agent: "agent-m", Host: "s1", Account: "deploy", TTL: 1800 * time.Second, Now: epoch}
	if len(asked) != 1 || asked[0].ID != want.ID || asked[0].Agent != want.Agent || asked[0].Host != want.Host || asked[0].Account != want.Account || asked[0].TTL != want.TTL || !asked[0].Now.Equal(want.Now) || asked[0].Doc.Version != 1 {
		t.Errorf("the check was asked %+v; want %+v on version 1", asked, want)
	}
}

func TestPassRefusesWhatTheScopeTheClockTheKeysAndTheChecksDoNotAllow(t *testing.T) {
	refuse := checkFunc(func(Query) error { return errors.New("refused") })
	for _, row := range []struct {
		name   string
		policy func(*policydoc.Doc)
		req    func(*agentdoc.Request)
		signer int
		checks func(*testing.T) []Check
		want   string
	}{
		{name: "a request 901 seconds old", req: func(r *agentdoc.Request) { r.TS = tsOf(epoch.Add(-901 * time.Second)) }, want: reasonWindow},
		{name: "a request 31 seconds ahead", req: func(r *agentdoc.Request) { r.TS = tsOf(epoch.Add(31 * time.Second)) }, want: reasonWindow},
		{name: "a host that the scope does not cover", req: func(r *agentdoc.Request) { r.Host = "s2" }, want: reasonNotCovered},
		{name: "an account that the scope does not cover", req: func(r *agentdoc.Request) { r.Account = "logs" }, want: reasonNotCovered},
		{name: "an agent that the scope does not name", policy: func(d *policydoc.Doc) {
			d.Agents = entries(
				policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(1)}},
				policydoc.Entry[policydoc.Agent]{Name: "agent-x", Value: policydoc.Agent{Key: keyLine(2)}})
			ops(func(del *policydoc.Delegation) { del.Scope.Agents = policydoc.NewList("agent-x") })(d)
		}, want: reasonNotCovered},
		{name: "a lifetime over the scope's longest", req: func(r *agentdoc.Request) { r.TTL = 3601 }, want: reasonScope},
		{name: "a certificate that would outlive the delegation", policy: ops(func(d *policydoc.Delegation) { d.Expires = epoch.Unix() + 1000 }), want: reasonScope},
		{name: "a command that the scope does not list", policy: ops(func(d *policydoc.Delegation) { d.Scope.Commands = policydoc.NewList("uptime") }), req: func(r *agentdoc.Request) { r.Command = "id" }, want: reasonScope},
		{name: "no command for an account that reaches root", policy: func(d *policydoc.Doc) {
			d.Hosts = entries(policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test", RootAccount: "deploy"}})
		}, want: reasonScope},
		{name: "a signature by a key that no agent has", signer: 5, want: reasonUnverified},
		{name: "an agent whose key the owner replaced", policy: func(d *policydoc.Doc) {
			d.Agents = entries(policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(5)}})
		}, want: reasonUnverified},
		{name: "a request that names another agent than its key's", req: func(r *agentdoc.Request) { r.Agent = "agent-x" }, want: reasonUnverified},
		{name: "a request for another tenant", req: func(r *agentdoc.Request) { r.Tenant = "6f1c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77" }, want: reasonUnverified},
		{name: "a check that refuses", checks: func(*testing.T) []Check { return []Check{refuse} }, want: reasonCheck},
		{name: "a check that panics", checks: func(*testing.T) []Check { return []Check{checkFunc(func(Query) error { panic("boom") })} }, want: reasonCheck},
		{name: "a check after one that refused", checks: func(t *testing.T) []Check {
			return []Check{refuse, checkFunc(func(Query) error { t.Error("a check ran after one had refused"); return nil })}
		}, want: reasonCheck},
	} {
		t.Run(row.name, func(t *testing.T) {
			// The owner's checks may spend something (a CI token), so none runs for a request that the rules above them refuse.
			checks := []Check{checkFunc(func(Query) error { t.Errorf("a check ran for a request that is refused for %s", row.want); return nil })}
			if row.checks != nil {
				checks = row.checks(t)
			}
			signer := row.signer
			if signer == 0 {
				signer = 1
			}
			r := newRig(t, row.policy, checks)
			req := request(t, epoch, 1800)
			if row.req != nil {
				row.req(&req)
			}
			r.co.pages[0] = []*ownerv1.AccessRequest{wire(t, signerN(signer), req)}
			tally := r.pass(epoch)
			if tally.Refused[row.want] != 1 || tally.Approved != 0 || tally.Seen != 1 {
				t.Errorf("Tally = %+v; want 1 refusal for %s", tally, row.want)
			}
			if len(r.co.approved) != 0 || r.a.state.Journal.Signed(reqID) {
				t.Errorf("the approver sent %d certificates and journaled = %v; want none", len(r.co.approved), r.a.state.Journal.Signed(reqID))
			}
			if strings.Contains(r.logs.String(), "could not be verified") {
				t.Errorf("an ordinary refusal was logged as a verifier fault: %s", r.logs.String())
			}
		})
	}
}

func TestPassEndsOnAPageThatTheSchemaRefuses(t *testing.T) {
	for _, row := range []struct {
		name     string
		listed   []*ownerv1.AccessRequest
		noAnswer bool
	}{
		{name: "a request over the cap", listed: []*ownerv1.AccessRequest{signedWire(t, signerN(1), bytes.Repeat([]byte{'x'}, agentdoc.MaxRequest+1))}},
		{name: "no response and no error", noAnswer: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t, nil, []Check{allow}, row.listed...)
			r.co.noAnswer = row.noAnswer
			if _, err := r.a.Pass(t.Context(), epoch); !errors.Is(err, errMalformed) {
				t.Errorf("Pass = %v; want errMalformed", err)
			}
		})
	}
}

func TestPassVerifiesARepeatedRequestOnce(t *testing.T) {
	req := agentM(t, nil)
	once := newRig(t, nil, []Check{allow}, req)
	once.pass(epoch)
	thrice := newRig(t, nil, []Check{allow}, req, req, req)
	tally := thrice.pass(epoch)
	if thrice.verifier.calls != once.verifier.calls || tally.Seen != 3 || tally.Approved != 1 || tally.Refused[reasonReplayed] != 2 {
		t.Errorf("3 listings took %d verifications and gave %+v; want the %d of 1 listing, 1 approval and 2 replays", thrice.verifier.calls, tally, once.verifier.calls)
	}
}

func TestPassLogsAVerifierThatCannotRunOnceWithTheRequestsHash(t *testing.T) {
	ar := agentM(t, nil)
	r := newRig(t, nil, []Check{allow}, ar)
	r.verifier.err = fmt.Errorf("%w: test", sshsig.ErrCannotVerify)
	for range 2 {
		if tally := r.pass(epoch); tally.Refused[reasonUnverified] != 1 {
			t.Fatalf("Tally = %+v; want the request unverified", tally)
		}
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(ar.GetRequest().GetPayload()))
	if n := strings.Count(r.logs.String(), "a request could not be verified"); n != 1 || !strings.Contains(r.logs.String(), hash) || !strings.Contains(r.logs.String(), sshsig.ErrCannotVerify.Error()) {
		t.Errorf("the log holds %d warnings; want 1 with the hash %s and %q: %s", n, hash, sshsig.ErrCannotVerify, r.logs.String())
	}
}

func TestPassSignsARequestOnceInOnePassAndAfterARestart(t *testing.T) {
	var checked int
	count := checkFunc(func(Query) error { checked++; return nil })
	req := agentM(t, nil)
	r := newRig(t, nil, []Check{count}, req, req)
	if tally := r.pass(epoch); tally.Approved != 1 || tally.Refused[reasonReplayed] != 1 {
		t.Errorf("first pass Tally = %+v; want 1 approved and 1 replayed", tally)
	}
	r.restart(epoch.Add(10*time.Second), []Check{count})
	r.co.pages[0] = []*ownerv1.AccessRequest{req}
	if tally := r.pass(epoch.Add(10 * time.Second)); tally.Approved != 0 || tally.Refused[reasonReplayed] != 1 {
		t.Errorf("second pass Tally = %+v; want the request replayed", tally)
	}
	if len(r.co.approved) != 1 || checked != 1 {
		t.Errorf("uploads = %d, checks run = %d; want 1 of each", len(r.co.approved), checked)
	}
}

func TestPassLogsARefusedRequestOnceAcrossPasses(t *testing.T) {
	r := newRig(t, nil, []Check{allow}, agentM(t, func(q *agentdoc.Request) { q.TS = tsOf(epoch.Add(-901 * time.Second)) }))
	for range 3 {
		if tally := r.pass(epoch); tally.Refused[reasonWindow] != 1 {
			t.Fatalf("Tally = %+v; want the request refused for its window", tally)
		}
	}
	if n := strings.Count(r.logs.String(), `"decision":"refused"`); n != 1 {
		t.Errorf("the log holds %d refusals of the request; want 1", n)
	}
}

func TestPassHandlesEachAnswerToApprove(t *testing.T) {
	const leak = "TOKEN-7"
	for _, row := range []struct {
		name    string
		resp    *approverv1.ApproveResponse
		err     error
		want    Tally
		pending int
	}{
		{name: "stored", resp: stored(), want: Tally{Approved: 1}},
		{name: "duplicate", resp: &approverv1.ApproveResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE}, want: Tally{Approved: 1}},
		{name: "stale", resp: refusedWith(ownerv1.Refusal_REFUSAL_STALE), want: Tally{Lost: 1}},
		{name: "window", resp: refusedWith(ownerv1.Refusal_REFUSAL_WINDOW), want: Tally{Lost: 1}},
		{name: "scope", resp: refusedWith(ownerv1.Refusal_REFUSAL_SCOPE), want: Tally{Refused: map[string]int{reasonCoordinatorRefused: 1}}},
		{name: "a request that the coordinator does not know", err: connect.NewError(connect.CodeNotFound, leak), want: Tally{Refused: map[string]int{reasonCoordinatorRefused: 1}}},
		{name: "a call that fails", err: connect.NewError(connect.CodeUnavailable, leak), pending: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			r := newRig(t, nil, []Check{allow}, agentM(t, nil))
			r.co.answer = func(*approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) { return row.resp, row.err }
			tally := r.pass(epoch)
			if tally.Approved != row.want.Approved || tally.Lost != row.want.Lost || !maps.Equal(tally.Refused, row.want.Refused) {
				t.Errorf("Tally = %+v; want %+v", tally, row.want)
			}
			if n := len(r.a.state.Journal.Pending(epoch)); n != row.pending {
				t.Errorf("%d certificates are pending; want %d", n, row.pending)
			}
			r.pass(epoch.Add(5 * time.Second))
			if want := 1 + row.pending; len(r.co.approved) != want {
				t.Errorf("the coordinator was sent %d uploads over 2 passes; want %d", len(r.co.approved), want)
			}
			if strings.Contains(r.logs.String(), leak) {
				t.Errorf("the coordinator's message reached the log: %s", r.logs.String())
			}
		})
	}
}

func TestPassUploadsTheJournaledCertificateAfterAFailedUploadAndSignsNoSecond(t *testing.T) {
	r := newRig(t, nil, []Check{allow}, agentM(t, nil))
	r.co.answer = func(*approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, "")
	}
	r.pass(epoch)
	r.restart(epoch.Add(30*time.Second), []Check{allow})
	r.co.answer = nil
	tally := r.pass(epoch.Add(30 * time.Second))
	if len(r.co.approved) != 2 || !bytes.Equal(r.co.approved[0].Cert, r.co.approved[1].Cert) {
		t.Fatalf("the coordinator was sent %d uploads; want the same certificate twice", len(r.co.approved))
	}
	if n := len(r.a.state.Journal.Pending(epoch.Add(30 * time.Second))); n != 0 {
		t.Errorf("%d certificates are still pending after a stored upload", n)
	}
	cert, err := approvaljournal.ParseCert(r.co.approved[1].Cert)
	if err != nil {
		t.Fatalf("the upload is no certificate: %v", err)
	}
	serial := `"serial":` + strconv.FormatUint(cert.Serial, 10)
	if tally.Approved != 1 || len(tally.Refused) != 0 || strings.Count(r.logs.String(), `"decision":"approved"`) != 1 ||
		!strings.Contains(r.logs.String(), serial) || strings.Contains(r.logs.String(), reasonReplayed) {
		t.Errorf("Tally = %+v; want 1 approval with %s in the log and no replay: %s", tally, serial, r.logs.String())
	}
}

func TestPassSignsNoSecondCertificateAfterTheFirstEnded(t *testing.T) {
	r := newRig(t, nil, []Check{allow}, agentM(t, func(q *agentdoc.Request) { q.TTL = policydoc.MinTTL }))
	r.co.answer = func(*approverv1.ApproveRequest) (*approverv1.ApproveResponse, error) {
		return nil, connect.NewError(connect.CodeUnavailable, "")
	}
	r.pass(epoch)
	tally := r.pass(epoch.Add(65 * time.Second))
	if len(r.co.approved) != 1 || tally.Refused[reasonReplayed] != 1 || tally.Approved != 0 || !r.a.state.Journal.Signed(reqID) {
		t.Errorf("the coordinator was sent %d uploads and the Tally is %+v; want 1 upload and the request refused as a replay", len(r.co.approved), tally)
	}
}

type liar struct {
	ssh.Signer
	says ssh.PublicKey
}

func (l liar) PublicKey() ssh.PublicKey { return l.says }

func TestPassSignsNothingThatTheDelegationWouldNotAccept(t *testing.T) {
	r := newRig(t, nil, []Check{allow}, agentM(t, nil))
	r.a.key = liar{Signer: signerN(5), says: signerN(3).PublicKey()}
	tally := r.pass(epoch)
	if tally.Refused[reasonCertificate] != 1 || len(r.co.approved) != 0 || r.a.state.Journal.Signed(reqID) {
		t.Errorf("Tally = %+v, uploads = %d, journaled = %v; want 1 refusal for the certificate, no upload and no line", tally, len(r.co.approved), r.a.state.Journal.Signed(reqID))
	}
}

func TestPassReadsAtMostMaxPages(t *testing.T) {
	r := newRig(t, nil, []Check{allow})
	r.co.pages = make([][]*ownerv1.AccessRequest, 3*maxPages)
	r.pass(epoch)
	r.pass(epoch.Add(5 * time.Second))
	if want := 2 * maxPages; r.co.listed != want {
		t.Errorf("2 passes read %d pages; want %d", r.co.listed, want)
	}
	if n := strings.Count(r.logs.String(), errMoreThanAPass.Error()); n != 1 {
		t.Errorf("the log holds %d warnings that requests are left unread; want 1: %s", n, r.logs.String())
	}
}

func TestPassEndsOnAJournalThatCannotBeWritten(t *testing.T) {
	r := newRig(t, nil, []Check{allow}, agentM(t, nil))
	if err := r.a.state.Journal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.a.Pass(t.Context(), epoch); !errors.Is(err, approvaljournal.ErrJournal) || len(r.co.approved) != 0 {
		t.Errorf("Pass = %v with %d uploads; want ErrJournal and none", err, len(r.co.approved))
	}
}

func TestNewRefusesAnInputItCannotUse(t *testing.T) {
	valid := newRig(t, nil, []Check{allow}).a
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, row := range []struct {
		name   string
		s      *State
		tenant string
		key    ssh.Signer
		c      Coordinator
		checks []Check
		log    *slog.Logger
		want   error
	}{
		{name: "all given", s: valid.state, tenant: tenant, key: valid.key, c: valid.coord, checks: valid.checks, log: log},
		{name: "no state", tenant: tenant, key: valid.key, c: valid.coord, checks: valid.checks, log: log, want: ErrNilInput},
		{name: "a state with no verifier", s: &State{}, tenant: tenant, key: valid.key, c: valid.coord, checks: valid.checks, log: log, want: ErrNilInput},
		{name: "no tenant", s: valid.state, key: valid.key, c: valid.coord, checks: valid.checks, log: log, want: ErrNilInput},
		{name: "no key", s: valid.state, tenant: tenant, c: valid.coord, checks: valid.checks, log: log, want: ErrNilInput},
		{name: "no coordinator", s: valid.state, tenant: tenant, key: valid.key, checks: valid.checks, log: log, want: ErrNilInput},
		{name: "no logger", s: valid.state, tenant: tenant, key: valid.key, c: valid.coord, checks: valid.checks, want: ErrNilInput},
		{name: "no check", s: valid.state, tenant: tenant, key: valid.key, c: valid.coord, log: log, want: ErrNoChecks},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := New(row.s, row.tenant, row.key, row.c, row.checks, nil, row.log); !errors.Is(err, row.want) {
				t.Errorf("New = %v; want %v", err, row.want)
			}
		})
	}
}
