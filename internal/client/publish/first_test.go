package publish

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/waittest"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/pkg/svc/dial"
)

const (
	tenant      = "123e4567-e89b-42d3-a456-426614174000"
	otherTenant = "223e4567-e89b-42d3-a456-426614174000"
)

var noRecords = func() string {
	sum := sha256.Sum256(make([]byte, 8))
	return "sha256:" + hex.EncodeToString(sum[:])
}()

const testLockWait = time.Second

// coordinatorFake is the coordination service's PublishPolicy and GetPolicy over the real Connect handler types. It holds a
// call token to the call, the body that arrived and a key of the anchor, and a read token to the owner's read key, as a
// coordinator does.
type coordinatorFake struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	service    *svc.Service
	anchor     []ssh.PublicKey
	anchorRead []ssh.PublicKey
	verifier   *sshsig.OpenSSHVerifier
	now        func() time.Time

	calls                        atomic.Int64
	onCall                       atomic.Pointer[func()]
	down                         atomic.Bool
	deny                         atomic.Bool
	refuse                       atomic.Bool
	refusal                      atomic.Int32
	version                      atomic.Uint64
	downPublish                  atomic.Bool
	onPublish                    atomic.Pointer[func()]
	policyLimited, grantsLimited atomic.Int64
	afterStore                   atomic.Pointer[func() error]
	coordKeys                    atomic.Pointer[ownerv1.GetCoordinatorKeysResponse]
	activity                     atomic.Pointer[ownerv1.ListActivityResponse]
	// onBind is what the hosted CA answers to a bind job, and while it is nil the service is unimplemented, as one that hosts
	// no CA is. binds counts the calls that reached it.
	onBind          atomic.Pointer[func(*ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error)]
	binds           atomic.Int64
	coordKeysSays   atomic.Pointer[string]
	coordKeysStatus atomic.Pointer[string]
	answerRecords   atomic.Pointer[func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error)]
	// onList runs on each call of ListRecords, endless gives every page a next cursor, and listFails makes it answer with an error. stalls makes
	// it wait until the call's context ends, or for [stallLimit], and then answer with an empty list, as a slow service would.
	onList     atomic.Pointer[func()]
	endless    atomic.Bool
	listFails  atomic.Bool
	stalls     atomic.Bool
	repeats    atomic.Bool
	extraPages atomic.Int32
	descends   atomic.Bool

	getPolicyFailsAt atomic.Uint64
	onGetPolicy      atomic.Pointer[func(version uint64)]
	// onReport runs on each GetHostReport before the service takes mu, so that it may call the service itself.
	onReport atomic.Pointer[func(host string)]

	joinRequests     *ownerv1.ListJoinRequestsResponse
	joinRequestsFail error
	joinRuns         *joinRequestFake
	joinBlocks       *joinBlockFake

	mu       sync.Mutex
	head     *commonv1.Entry
	stored   map[uint64]*commonv1.Entry
	keyLists map[string]*commonv1.Entry

	held      [][]byte
	requests  []*ownerv1.PublishPolicyRequest
	tokenKeys []string
	// posted are the records that PostRecords took, listed the records that ListRecords serves page entries at a time (all
	// at once when page is 0), and approved the requests that ListRequests serves.
	posted, listed []*commonv1.Entry
	order          []string
	page           int
	listedIDs      map[*commonv1.Entry]string
	hides          map[string][]string
	anyScope       bool
	approved       []*ownerv1.AccessRequest
	timeouts       []string
	chains         map[string][]*commonv1.Entry
	grants         []*ownerv1.PublishGrantsRequest
	answerGrants   atomic.Pointer[func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error)]
	insteadOf      map[string]*commonv1.Entry
	hostKeys       map[string]*commonv1.Signed
	// hostKeyPuts are the PutHostKey requests in the order that they arrived, and answerHostKey is the answer in place of
	// STORED when it is set. afterHostKey runs once a PutHostKey was answered.
	hostKeyPuts   []*ownerv1.PutHostKeyRequest
	answerHostKey atomic.Pointer[func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error)]
	afterHostKey  atomic.Pointer[func()]
	// needsHostKey is that a host has a row only once it has a key document in hostKeys, as at the coordination service: a
	// grants document for a host with none is refused with REFUSAL_SCOPE, and GetHostKey answers not_found for it. A fixture
	// that publishes for a host of an opted-in world gives it the row with [coordinatorFake.keyHost].
	needsHostKey atomic.Bool
	// reports are the applied-state reports that GetHostReport serves, by host. A host with no entry gets a signed report
	// of a host that runs the head of its chain, or none if it has no chain, an entry changes that report before it is
	// signed, and a nil entry is not_found.
	reports     map[string]func(*hostreport.AppliedReport)
	reportSays  atomic.Pointer[string]
	reportReads atomic.Int64
	admin       ssh.Signer
	reportKeys  map[string]ssh.Signer
	invites     *inviteFake
	signIn      methodsFake
}

func startCoordinator(t *testing.T, anchor []ssh.PublicKey, readKey ssh.PublicKey, verifier *sshsig.OpenSSHVerifier) *coordinatorFake {
	t.Helper()
	cert, err := coordinatorCert()
	if err != nil {
		t.Fatal(err)
	}
	return startCoordinatorWith(t, anchor, readKey, verifier, cert, func(url string) (*svc.Service, error) {
		return svc.New(url, svc.LeafPin(cert.Certificate[0]).String(), "", "")
	})
}

type callerKey struct{}

// callerContext is the context of the HTTP request that ctx serves, which ends when the caller abandons the call, while ctx
// carries connect's deadline cut to the millisecond and can end up to 1 ms early. It panics when the handler kept none,
// because falling back to ctx would bring that race back unseen.
func callerContext(ctx context.Context) context.Context {
	c, ok := ctx.Value(callerKey{}).(context.Context)
	if !ok {
		panic("callerContext: the call did not pass through startCoordinatorWith's handler, which keeps the caller's context")
	}
	return c
}

func startCoordinatorWith(t *testing.T, anchor []ssh.PublicKey, readKey ssh.PublicKey, verifier *sshsig.OpenSSHVerifier, cert tls.Certificate, service func(url string) (*svc.Service, error)) *coordinatorFake {
	t.Helper()
	f := &coordinatorFake{anchor: anchor, anchorRead: []ssh.PublicKey{readKey}, verifier: verifier, now: time.Now}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), f)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if hook := f.onCall.Load(); hook != nil {
			(*hook)()
		}
		if hook := f.onPublish.Load(); hook != nil && strings.HasSuffix(r.URL.Path, "/PublishPolicy") {
			(*hook)()
		}
		if f.down.Load() || (f.downPublish.Load() && strings.HasSuffix(r.URL.Path, "/PublishPolicy")) {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if status := f.coordKeysStatus.Load(); status != nil && strings.HasSuffix(r.URL.Path, "/GetCoordinatorKeys") {
			f.answerWithStatusLine(w, *status)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || (f.deny.Load() && strings.HasSuffix(r.URL.Path, "/PublishPolicy")) || !f.accepts(r, body) {
			refuseToken(w)
			return
		}
		f.mu.Lock()
		f.timeouts = append(f.timeouts, r.Header.Get("Connect-Timeout-Ms"))
		f.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, r.Context())))
	}))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	if f.service, err = service(ts.URL); err != nil {
		t.Fatal(err)
	}
	return f
}

// coordinatorCert is the 1 certificate that every test coordinator serves, over an ECDSA P-256 key made once per test process,
// because the RSA key of httptest.NewTLSServer costs about 10 s of handshakes under the race detector.
var coordinatorCert = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "publish-test-coordinator"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Date(2084, time.January, 29, 16, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
})

// answerWithStatusLine writes a 502 with reason as its phrase and a body that is no JSON, by hand, because net/http
// writes only the reason phrases that it knows.
func (f *coordinatorFake) answerWithStatusLine(w http.ResponseWriter, reason string) {
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = buf.WriteString("HTTP/1.1 502 " + reason + "\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot json")
	_ = buf.Flush()
}

// readSigners are the keys that may sign a read token: the anchor's admin and read keys while the tenant has no head, and
// once it has one only those of that head, so a backup key that a thief removed is no longer trusted. The caller holds f.mu.
func (f *coordinatorFake) readSigners() []ssh.PublicKey { return f.signers(true) }

func (f *coordinatorFake) adminSigners() []ssh.PublicKey { return f.signers(false) }

func (f *coordinatorFake) signers(withRead bool) []ssh.PublicKey {
	if f.head == nil {
		if withRead {
			return append(slices.Clone(f.anchor), f.anchorRead...)
		}
		return slices.Clone(f.anchor)
	}
	draft, err := policydoc.ParseDraft(f.head.GetObject())
	if err != nil {
		return []ssh.PublicKey{}
	}
	doc := draft.DraftDoc()
	var lines []string
	for _, k := range doc.AdminKeys.All() {
		lines = append(lines, k.Key)
	}
	if withRead {
		for _, k := range doc.ReadKeys.All() {
			lines = append(lines, k.Key)
		}
	}
	signers := []ssh.PublicKey{}
	for _, line := range lines {
		if pub, err := names.KeyLine(line); err == nil {
			signers = append(signers, pub)
		}
	}
	return signers
}

// refuseToken answers as the coordinator does to any token that it does not take: an unauthenticated Connect error that says
// only that, so that a key that was never trusted and one that the head dropped get the same answer.
func refuseToken(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"code":"unauthenticated","message":"unauthenticated"}`)
}

// acceptsRead checks a read token: it is for this tenant, service and procedure, now, and is signed by a key that
// [coordinatorFake.readSigners] names.
func (f *coordinatorFake) acceptsRead(r *http.Request) bool {
	tok, err := readauth.Parse(r.Header.Get(readauth.Header))
	if err != nil {
		return false
	}
	expect := readauth.Expect{Tenant: r.Header.Get(coordinator.TenantHeader), Services: []*svc.Service{f.service}, Procedure: r.URL.Path, Now: f.now()}
	if tok.Check(expect) != nil {
		return false
	}
	f.mu.Lock()
	signers := f.readSigners()
	f.mu.Unlock()
	i := slices.IndexFunc(signers, func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == tok.Claims().Key })
	if i < 0 {
		return false
	}
	_, err = tok.Verify(r.Context(), f.verifier, signers[i])
	return err == nil
}

// accepts checks a call token: it is for this tenant, service and procedure, now, covers the body that arrived, and names a
// key that [coordinatorFake.readSigners] names. A key that the head dropped, or that no head holds yet, such as a recovered
// device's staged read key, is refused.
func (f *coordinatorFake) accepts(r *http.Request, body []byte) bool {
	if r.Header.Get(readauth.Header) != "" {
		return f.acceptsRead(r)
	}
	tok, err := readauth.ParseCall(r.Header.Get(readauth.CallHeader))
	if err != nil {
		return false
	}
	err = tok.Check(readauth.Expect{Tenant: r.Header.Get(coordinator.TenantHeader), Services: []*svc.Service{f.service}, Procedure: r.URL.Path, Now: f.now()})
	f.mu.Lock()
	signers := f.readSigners()
	if r.URL.Path == ownerv1connect.OwnerServiceLiftJoinBlockProcedure {
		signers = f.adminSigners()
	}
	f.mu.Unlock()
	i := slices.IndexFunc(signers, func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == tok.Claims().Key })
	if err != nil || i < 0 {
		return false
	}
	if _, err := tok.CheckBody(body, signers[i]); err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenKeys = append(f.tokenKeys, tok.Claims().Key)
	return true
}

func (f *coordinatorFake) PublishPolicy(_ context.Context, req *ownerv1.PublishPolicyRequest) (*ownerv1.PublishPolicyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	f.order = append(f.order, "policy")
	if limitHolds(&f.policyLimited) {
		return nil, errLimit
	}
	if f.refuse.Load() {
		why := cmp.Or(ownerv1.Refusal(f.refusal.Load()), ownerv1.Refusal_REFUSAL_QUORUM)
		return &ownerv1.PublishPolicyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why, KeylistRefused: true}, nil
	}
	draft, err := policydoc.ParseDraft(req.GetPolicy().GetObject())
	if err != nil {
		return nil, err
	}
	version := cmp.Or(f.version.Load(), draft.DraftDoc().Version)
	object := req.GetPolicy().GetObject()
	if slices.ContainsFunc(f.held, func(b []byte) bool { return bytes.Equal(b, object) }) {
		return &ownerv1.PublishPolicyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, Version: &version}, nil
	}
	f.put(draft.DraftDoc().Version, req.GetPolicy())
	f.holdKeyList(req.GetKeylist())
	f.held = append(f.held, object)
	if after := f.afterStore.Load(); after != nil {
		if err := (*after)(); err != nil {
			return nil, err
		}
	}
	return &ownerv1.PublishPolicyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Version: &version}, nil
}

func (f *coordinatorFake) holdKeyList(list *commonv1.Entry) {
	if f.keyLists == nil {
		f.keyLists = map[string]*commonv1.Entry{}
	}
	for _, sig := range list.GetSigs() {
		if pub, err := sshsig.Signer(sig); err == nil {
			f.keyLists[sshsig.SecretID(pub)] = &commonv1.Entry{Object: list.GetObject(), Sigs: [][]byte{sig}}
		}
	}
}

func (f *coordinatorFake) ListKeyLists(context.Context, *ownerv1.ListKeyListsRequest) (*ownerv1.ListKeyListsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.keyLists))
	for id := range f.keyLists {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	resp := &ownerv1.ListKeyListsResponse{}
	for _, id := range ids {
		resp.Keylists = append(resp.Keylists, f.keyLists[id])
	}
	return resp, nil
}

func (f *coordinatorFake) PostRecords(_ context.Context, req *ownerv1.OwnerServicePostRecordsRequest) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.posted = append(f.posted, req.GetEntries()...)
	f.order = append(f.order, "records "+strconv.Itoa(len(req.GetEntries())))
	if answer := f.answerRecords.Load(); answer != nil {
		return (*answer)(req.GetEntries())
	}
	resp := &ownerv1.OwnerServicePostRecordsResponse{}
	for range req.GetEntries() {
		resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED})
	}
	return resp, nil
}

func listedScope(e *commonv1.Entry) string {
	ns, ok := namespaceOf(e)
	if !ok {
		return ""
	}
	k, err := bundle.KeptOf(bundle.Stored{ID: bundle.RecordID(e.GetObject()), Namespace: ns, Load: func() ([]byte, error) { return e.GetObject(), nil }})
	if err != nil {
		return ""
	}
	return k.Rev.Scope
}

// ListRecords serves f.listed in ascending ID order, in pages, with the index of the page's first entry as the cursor, which does not
// ascend as text. A request that names a server gets the records of that server's scopes, less those that f.hides leaves out. While
// f.endless is set every page has a next, and while f.repeats is set each page ends in the cursor that it was given.
func (f *coordinatorFake) ListRecords(ctx context.Context, req *ownerv1.ListRecordsRequest) (*ownerv1.ListRecordsResponse, error) {
	if hook := f.onList.Load(); hook != nil {
		(*hook)()
	}
	if f.stalls.Load() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(stallLimit):
		}
	}
	if f.listFails.Load() {
		return nil, errors.New("the store is down")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listedIDs == nil {
		f.listedIDs = map[*commonv1.Entry]string{}
	}
	for _, e := range f.listed {
		if _, ok := f.listedIDs[e]; !ok {
			f.listedIDs[e] = bundle.RecordID(e.GetObject())
		}
	}
	listed := slices.SortedFunc(slices.Values(f.listed), func(a, b *commonv1.Entry) int { return strings.Compare(f.listedIDs[a], f.listedIDs[b]) })
	listed = slices.DeleteFunc(listed, func(e *commonv1.Entry) bool {
		return (req.Server != nil && !f.anyScope && !kept.ScopeHolds(listedScope(e), req.GetServer())) || slices.Contains(f.hides[req.GetServer()], f.listedIDs[e])
	})
	from, _ := strconv.Atoi(strings.TrimPrefix(req.GetAfter(), "at"))
	from = min(from, len(listed))
	to := len(listed)
	if f.page > 0 {
		to = min(to, from+f.page)
	}
	resp := &ownerv1.ListRecordsResponse{Entries: listed[from:to]}
	if f.descends.Load() {
		slices.Reverse(resp.Entries)
	}
	cursor, more := to, to < len(listed)
	if f.repeats.Load() {
		cursor = from
	}
	if f.endless.Load() || f.repeats.Load() {
		more = f.extraPages.Add(1) <= 50
	}
	if more {
		next := "at" + strconv.Itoa(cursor)
		resp.Next = &next
	}
	return resp, nil
}

func (f *coordinatorFake) ListRequests(_ context.Context, _ *ownerv1.OwnerServiceListRequestsRequest) (*ownerv1.OwnerServiceListRequestsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &ownerv1.OwnerServiceListRequestsResponse{}
	for _, r := range f.approved {
		resp.Requests = append(resp.Requests, ownerv1.ListedAccess(r))
	}
	if f.endless.Load() {
		next := "more"
		resp.Next = &next
	}
	return resp, nil
}

func (f *coordinatorFake) GetCoordinatorKeys(ctx context.Context, req *ownerv1.GetCoordinatorKeysRequest) (*ownerv1.GetCoordinatorKeysResponse, error) {
	if says := f.coordKeysSays.Load(); says != nil {
		return nil, connect.NewError(connect.CodeUnavailable, *says)
	}
	if offered := f.coordKeys.Load(); offered != nil {
		return offered, nil
	}
	return f.UnimplementedOwnerServiceHandler.GetCoordinatorKeys(ctx, req)
}

func (f *coordinatorFake) BindHostedCA(ctx context.Context, req *ownerv1.BindHostedCARequest) (*ownerv1.BindHostedCAResponse, error) {
	f.binds.Add(1)
	if hosted := f.onBind.Load(); hosted != nil {
		return (*hosted)(req)
	}
	return f.UnimplementedOwnerServiceHandler.BindHostedCA(ctx, req)
}

func (f *coordinatorFake) put(version uint64, entry *commonv1.Entry) {
	if f.stored == nil {
		f.stored = map[uint64]*commonv1.Entry{}
	}
	f.stored[version], f.head = entry, entry
}

func (f *coordinatorFake) GetPolicy(_ context.Context, req *ownerv1.GetPolicyRequest) (*ownerv1.GetPolicyResponse, error) {
	if hook := f.onGetPolicy.Load(); hook != nil && req.Version != nil {
		(*hook)(*req.Version)
	}
	if req.Version != nil && f.getPolicyFailsAt.CompareAndSwap(*req.Version, 0) {
		return nil, connect.NewError(connect.CodeUnavailable, "the walk was cut")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.Version == nil {
		return &ownerv1.GetPolicyResponse{Policy: f.head}, nil
	}
	entry, ok := f.stored[*req.Version]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	return &ownerv1.GetPolicyResponse{Policy: entry}, nil
}

// PublishGrants holds a grants document to the chain of its server as the service does: a held document is DUPLICATE, one
// whose `previous` is no held document for the server, or that has none while a chain exists, is refused with
// REFUSAL_CHAIN, and any other is STORED. A document that follows an earlier one than the head replaces the documents after
// it.
func (f *coordinatorFake) PublishGrants(_ context.Context, req *ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grants = append(f.grants, req)
	if limitHolds(&f.grantsLimited) {
		return nil, errLimit
	}
	if answer := f.answerGrants.Load(); answer != nil {
		return (*answer)(req)
	}
	object := req.GetGrants().GetObject()
	draft, err := bundle.ParseDraft(bundle.KindGrants, object)
	if err != nil {
		return nil, err
	}
	g, _ := draft.DraftGrants()
	hash := bundle.RecordID(object)
	chain := f.chains[g.Server]
	switch {
	case f.needsHostKey.Load() && f.hostKeys[g.Server] == nil:
		why := ownerv1.Refusal_REFUSAL_SCOPE
		return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	case slices.ContainsFunc(chain, func(e *commonv1.Entry) bool { return bytes.Equal(e.GetObject(), object) }):
		return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, Hash: &hash}, nil
	case len(chain) > 0 && !slices.ContainsFunc(chain, func(e *commonv1.Entry) bool { return bundle.RecordID(e.GetObject()) == g.Previous }), len(chain) == 0 && g.Previous != "":
		why := ownerv1.Refusal_REFUSAL_CHAIN
		return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	if f.chains == nil {
		f.chains = map[string][]*commonv1.Entry{}
	}
	f.chains[g.Server] = append(chain, req.GetGrants())
	return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Hash: &hash}, nil
}

func (f *coordinatorFake) GetGrants(_ context.Context, req *ownerv1.GetGrantsRequest) (*ownerv1.GetGrantsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	chain := f.chains[req.GetServer()]
	if req.Hash != nil {
		if instead, ok := f.insteadOf[req.GetHash()]; ok {
			if instead == nil {
				return nil, connect.NewError(connect.CodeNotFound, "")
			}
			return &ownerv1.GetGrantsResponse{Grants: instead}, nil
		}
		for _, e := range chain {
			if bundle.RecordID(e.GetObject()) == req.GetHash() {
				return &ownerv1.GetGrantsResponse{Grants: e}, nil
			}
		}
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	if len(chain) == 0 {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	return &ownerv1.GetGrantsResponse{Grants: chain[len(chain)-1]}, nil
}

func (f *coordinatorFake) reportKey(host string) (ssh.Signer, error) {
	if key, ok := f.reportKeys[host]; ok {
		return key, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if f.reportKeys == nil {
		f.reportKeys = map[string]ssh.Signer{}
	}
	f.reportKeys[host] = key
	return key, nil
}

// GetHostKey serves the host's key document from f.hostKeys, or for a host with no entry one that f.admin signs and
// serves again as it is, so that a device that kept it reads a duplicate. A nil entry is not_found, and so is a missing
// entry when [coordinatorFake.needsHostKey] is set.
func (f *coordinatorFake) GetHostKey(_ context.Context, req *ownerv1.GetHostKeyRequest) (*ownerv1.GetHostKeyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	host := req.GetHost()
	doc, ok := f.hostKeys[host]
	switch {
	case ok && doc == nil, !ok && f.needsHostKey.Load():
		return nil, connect.NewError(connect.CodeNotFound, "")
	case !ok:
		var err error
		if doc, err = f.keyDocAt(host, f.now()); err != nil {
			return nil, err
		}
		if f.hostKeys == nil {
			f.hostKeys = map[string]*commonv1.Signed{}
		}
		f.hostKeys[host] = doc
	}
	return &ownerv1.GetHostKeyResponse{KeyDoc: doc}, nil
}

func (f *coordinatorFake) PutHostKey(_ context.Context, req *ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
	f.mu.Lock()
	f.hostKeyPuts = append(f.hostKeyPuts, req)
	answer := f.answerHostKey.Load()
	f.mu.Unlock()
	if after := f.afterHostKey.Load(); after != nil {
		defer (*after)()
	}
	if answer != nil {
		return (*answer)(req)
	}
	doc, err := hostreport.DecodeKeyDoc(req.GetKeyDoc().GetPayload())
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hostKeys == nil {
		f.hostKeys = map[string]*commonv1.Signed{}
	}
	f.hostKeys[doc.Host] = req.GetKeyDoc()
	return &ownerv1.PutHostKeyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}, nil
}

func (f *coordinatorFake) keyHost(t *testing.T, host string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, err := f.keyDocAt(host, f.now())
	if err != nil {
		t.Fatalf("making the key document of %s: %v", host, err)
	}
	if f.hostKeys == nil {
		f.hostKeys = map[string]*commonv1.Signed{}
	}
	f.hostKeys[host] = doc
}

func (f *coordinatorFake) keyDocAt(host string, at time.Time) (*commonv1.Signed, error) {
	key, err := f.reportKey(host)
	if err != nil {
		return nil, err
	}
	payload, err := hostcert.NewKeyDoc(tenant, host, key.PublicKey(), at)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(f.admin, hostreport.NamespaceHostKey, payload)
	if err != nil {
		return nil, err
	}
	return &commonv1.Signed{Payload: payload, Sig: sig}, nil
}

func (f *coordinatorFake) GetHostReport(_ context.Context, req *ownerv1.GetHostReportRequest) (*ownerv1.GetHostReportResponse, error) {
	f.reportReads.Add(1)
	if says := f.reportSays.Load(); says != nil {
		return nil, connect.NewError(connect.CodeUnavailable, *says)
	}
	if hook := f.onReport.Load(); hook != nil {
		(*hook)(req.GetHost())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	host := req.GetHost()
	edit, ok := f.reports[host]
	chain := f.chains[host]
	if (ok && edit == nil) || (len(chain) == 0 && !ok) {
		return nil, connect.NewError(connect.CodeNotFound, "")
	}
	key, err := f.reportKey(host)
	if err != nil {
		return nil, err
	}
	at := uint64(f.now().Unix()) //nolint:gosec // G115: the clock is positive
	report := hostreport.AppliedReport{
		Build: "1.0.0", FetcherKey: lineOf(key.PublicKey()), Host: host,
		Nonce: strings.Repeat("0123456789abcdef", 4), Records: noRecords, TimeMark: at, TS: at,
	}
	if len(chain) > 0 {
		head := chain[len(chain)-1]
		draft, err := bundle.ParseDraft(bundle.KindGrants, head.GetObject())
		if err != nil {
			return nil, err
		}
		g, _ := draft.DraftGrants()
		report.Hash, report.Version = bundle.RecordID(head.GetObject()), g.Version
	}
	if edit != nil {
		edit(&report)
	}
	payload, err := canon.Encode(report)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(key, hostreport.NamespaceApplied, payload)
	if err != nil {
		return nil, err
	}
	return &ownerv1.GetHostReportResponse{Report: &commonv1.Signed{Payload: payload, Sig: sig}, ReceivedAt: at}, nil
}

type world struct {
	admin             keys.Admin
	paths             localstate.Paths
	out               *bytes.Buffer
	co                *coordinatorFake
	helper            *signerHelper
	life              time.Duration
	republish         bool
	verifier          *sshsig.OpenSSHVerifier
	phone             ssh.Signer
	read              ssh.Signer
	narrowing         ssh.Signer
	countLife         time.Duration
	backupFile        string
	backupPub         ssh.PublicKey
	ownBackup         bool
	exe               string
	slept             waittest.SleepLog
	app               *callOfTheApp
	phoneRecoveryFile string
}

func (w *world) context(t *testing.T) context.Context {
	if w.app == nil {
		return t.Context()
	}
	return signer.WithCallbacks(t.Context(), w.app.sign, signertest.Check)
}

type worldOption func(*worldOptions)

type worldOptions struct {
	ownBackup    bool
	backupRounds string
	coordinator  func(t *testing.T, anchor []ssh.PublicKey, readKey ssh.PublicKey, verifier *sshsig.OpenSSHVerifier) *coordinatorFake
}

func passphraseBackup(o *worldOptions) { o.ownBackup = true }

const backupPassphrase = "the passphrase of the backup key"

type keyFile struct {
	file, pubFile []byte
	pub           ssh.PublicKey
}

// sharedBackup is the backup key file that every world not testing the passphrase step copies, made once per test process.
// The askpass program's answer for it is written once, so that no world changes it while another reads it.
var sharedBackup = sync.OnceValues(newSharedKeyFile)

var sharedRecovery = sync.OnceValues(newSharedKeyFile)

func newSharedKeyFile() (keyFile, error) {
	dir, err := os.MkdirTemp("", "publish-backup-")
	if err != nil {
		return keyFile{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "backup")
	pub, err := keygenBackup(context.Background(), path, sharedRounds)
	if err != nil {
		return keyFile{}, err
	}
	k := keyFile{pub: pub}
	if k.file, err = os.ReadFile(path); err != nil { //nolint:gosec // G304: the file ssh-keygen just made in a directory of this process's own
		return keyFile{}, err
	}
	if k.pubFile, err = os.ReadFile(path + ".pub"); err != nil { //nolint:gosec // G304: as above
		return keyFile{}, err
	}
	return k, writeAnswer(pub, backupPassphrase)
}

func copyBackupFile(t *testing.T, path string) ssh.PublicKey {
	return copyKeyFile(t, path, sharedBackup)
}

func copyKeyFile(t *testing.T, path string, shared func() (keyFile, error)) ssh.PublicKey {
	t.Helper()
	k, err := shared()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{path: k.file, path + ".pub": k.pubFile} {
		if err := os.WriteFile(name, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return k.pub
}

// makeBackupFile writes the key file under rounds of bcrypt, which a recovery reads at [recoveryRounds] or more.
func makeBackupFile(t *testing.T, path, rounds string) ssh.PublicKey {
	t.Helper()
	pub, err := keygenBackup(t.Context(), path, rounds)
	if err != nil {
		t.Fatal(err)
	}
	giveAnswer(t, pub, backupPassphrase)
	return pub
}

// The bcrypt rounds of a test's key files. A shared file takes 1 round, because a key of the default 16 rounds takes a
// second to open under the race detector, and a file that a recovery reads takes the 16 that a reader takes at the least.
const (
	sharedRounds   = "1"
	recoveryRounds = "16"
)

func keygenBackup(ctx context.Context, path, rounds string) (ssh.PublicKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := runKeygen(ctx, "-q", "-t", "ed25519", "-a", rounds, "-N", backupPassphrase, "-C", "", "-f", path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path + ".pub") //nolint:gosec // G304: the file ssh-keygen just made in the test's own directory
	if err != nil {
		return nil, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	return pub, err
}

func runKeygen(ctx context.Context, args ...string) error {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, keygen, args...).CombinedOutput(); err != nil { //nolint:gosec // G204: the program is the ssh-keygen of the build image and the arguments are the test's own
		return fmt.Errorf("ssh-keygen: %w: %s", err, out)
	}
	return nil
}

func (w *world) askpassFails(t *testing.T) {
	t.Helper()
	w.mustOwnBackup(t)
	giveAnswer(t, w.backupPub, "")
}

func (w *world) askpassAsked(t *testing.T) int {
	t.Helper()
	w.mustOwnBackup(t)
	return askedFor(t, w.backupPub)
}

func (w *world) mustOwnBackup(t *testing.T) {
	t.Helper()
	if !w.ownBackup {
		t.Fatal("the world shares its backup key with other worlds: make it with passphraseBackup to change or count its answers")
	}
}

func p256Signer(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func p256Key(t *testing.T) ssh.PublicKey {
	t.Helper()
	return p256Signer(t).PublicKey()
}

func newWorld(t *testing.T, fault string, mutate func(*keys.State), opts ...worldOption) *world {
	t.Helper()
	var o worldOptions
	for _, opt := range opts {
		opt(&o)
	}
	// A unix socket's path is limited to 103 bytes, and t.TempDir would put it under the name of the test.
	dir, err := os.MkdirTemp("", "p") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return dir
		}
		return ""
	}
	helper := newSignerHelper(t, dir)
	helper.set(t, signertest.FaultEnv, fault)
	phoneSigner := p256Signer(t)
	phoneKey := phoneSigner.PublicKey()
	readPub, readPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	readLine, err := ssh.NewPublicKey(readPub)
	if err != nil {
		t.Fatal(err)
	}
	line := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	verifier := newVerifier(t)
	readSigner, err := ssh.NewSignerFromKey(readPriv)
	if err != nil {
		t.Fatal(err)
	}
	start := startCoordinator
	if o.coordinator != nil {
		start = o.coordinator
	}
	w := &world{out: &bytes.Buffer{}, helper: helper, life: DefaultLife, verifier: verifier, phone: phoneSigner, read: readSigner,
		co: start(t, []ssh.PublicKey{phoneKey, signertest.PublicKey()}, readLine, verifier)}
	w.co.admin = phoneSigner
	w.backupFile = filepath.Join(dir, "keys", "backup-1")
	recoveryFile := filepath.Join(dir, "keys", "backup-2")
	w.ownBackup = o.ownBackup
	if w.ownBackup {
		w.backupPub = makeBackupFile(t, w.backupFile, cmp.Or(o.backupRounds, recoveryRounds))
	} else {
		w.backupPub = copyBackupFile(t, w.backupFile)
	}
	w.exe = filepath.Join(dir, "ensure-stub")
	if err := os.WriteFile(w.exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // G306: a script that the test runs, in its own temporary directory
		t.Fatal(err)
	}
	w.admin = keys.New(getenv)
	w.admin.LockWait = testLockWait
	w.admin.Terminal, w.admin.In, w.admin.Out, w.admin.Err = true, strings.NewReader("y\n"), w.out, w.out
	w.admin.Passphrase = func(prompt string) ([]byte, error) {
		return signer.ReadPassphrase(context.Background(), prompt, false, os.Getenv)
	}
	if w.paths, err = localstate.Resolve(getenv, "", ""); err != nil {
		t.Fatal(err)
	}
	s := keys.State{
		Keys: []keys.Key{
			{Label: "phone", Pub: line(phoneKey), Storage: "device", Kind: "device"},
			{Label: "mac", Pub: line(signertest.PublicKey()), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware,
				Signer: signer.Config{Kind: signer.KindExec, Cmd: helper.cmd(), Pub: signertest.Pub()}},
			// The 2 recovery keys go last, because the gate signs with the first key that has a signer, and a recovery key
			// has none.
			{Label: "backup-1", Pub: line(w.backupPub), Storage: signer.StorageSoftware, Kind: "recovery",
				Signer: signer.Config{Kind: signer.KindFile, Path: w.backupFile}},
			{Label: "backup-2", Pub: line(copyKeyFile(t, recoveryFile, sharedRecovery)), Storage: signer.StorageSoftware, Kind: "recovery",
				Signer: signer.Config{Kind: signer.KindFile, Path: recoveryFile}},
		},
		ReadKey: line(readLine), ReadKeyStore: keystest.PlaceReadKey(t, &w.admin, w.paths.Owner, readPriv), Tenant: tenant, CoordinatorURL: w.co.service.URL(), CoordinatorPin: w.co.service.Pin().String(), NewAccount: true,
	}
	if mutate != nil {
		mutate(&s)
	}
	if err := keys.Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
	w.writePolicy(t, "hosts: {}\n")
	return w
}

// newVerifier uses the scratch directory in TLMACCESS_TEST_SCRATCH, because the verifier insists that every directory
// above its scratch is closed to other users. Outside the build image the test is skipped and inside it fails, so a
// container change cannot drop these tests unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of a publish cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "publish-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func (w *world) writePolicy(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(w.paths.Owner, policyFile), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) publish(t *testing.T) error {
	t.Helper()
	return Publisher{Admin: w.admin, Life: w.life, Republish: w.republish, Verifier: w.verifier, sleepOverride: w.slept.Sleep}.Publish(t.Context())
}

func (w *world) state(t *testing.T) keys.State {
	t.Helper()
	s, err := keys.Load(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (w *world) asked(t *testing.T) []string {
	t.Helper()
	got, err := signertest.Signing(w.helper.logPath)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (w *world) signedSince(t *testing.T, n int) []string {
	t.Helper()
	noBatch := w.helper.settings[signertest.FaultEnv] == signertest.FaultNoBatch
	var signed []string
	for i, sub := range w.asked(t) {
		if i >= n && (!noBatch || !strings.HasPrefix(sub, "sign-")) {
			signed = append(signed, sub)
		}
	}
	return signed
}

const policyFile = "policy.yaml"

func TestFirstPublishSendsTheFirstPolicyThatTheOwnerStateMakes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	approvals := t.TempDir()
	w.helper.set(t, signertest.StateEnv, approvals)
	if err := w.publish(t); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(w.co.requests) != 1 || len(w.co.tokenKeys) != 1 {
		t.Fatalf("the coordinator took %d requests with %d tokens, want 1 of each", len(w.co.requests), len(w.co.tokenKeys))
	}
	if ms, err := strconv.Atoi(w.co.timeouts[0]); err != nil || ms <= 0 || ms > int(readauth.Life.Milliseconds()) {
		t.Errorf("the call carried a deadline of %q ms, want 1 to %d, so that it ends before its token can expire", w.co.timeouts[0], readauth.Life.Milliseconds())
	}
	req := w.co.requests[0]
	object := req.GetPolicy().GetObject()
	draft, err := policydoc.ParseDraft(object)
	if err != nil {
		t.Fatal(err)
	}
	doc := draft.DraftDoc()
	if doc.Tenant != tenant || doc.Version != 1 || doc.Previous != "" || doc.Services.CoordinatorURL != w.co.service.URL() {
		t.Errorf("the policy is for tenant %q, version %d, previous %q and services %+v", doc.Tenant, doc.Version, doc.Previous, doc.Services)
	}
	if doc.RoutineCA != "" || doc.RoutineCAOperator != "" || doc.CAHost != (policydoc.CAHost{}) || doc.NarrowingKey != "" || doc.SyncKeys.Len() != 0 {
		t.Errorf("the first policy holds a CA or a coordinator key that no one in the owner state decided: %+v", doc)
	}
	wantList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(object)))
	if err != nil || !bytes.Equal(wantList, req.GetKeylist().GetObject()) {
		t.Errorf("the key list is not the policy's: %v", err)
	}
	signerKey := signertest.PublicKey()
	if len(req.GetPolicy().GetSigs()) != 1 || len(req.GetKeylist().GetSigs()) != 3 {
		t.Fatalf("the request carries %d signatures of the policy and %d of the key list, want 1 and 3", len(req.GetPolicy().GetSigs()), len(req.GetKeylist().GetSigs()))
	}
	for _, d := range []struct {
		namespace string
		msg, sig  []byte
	}{{policydoc.Namespace, object, req.GetPolicy().GetSigs()[0]}, {policydoc.KeyListNamespace, wantList, req.GetKeylist().GetSigs()[0]}} {
		if _, err := sshsig.Verify([]ssh.PublicKey{signerKey}, d.namespace, d.msg, d.sig); err != nil {
			t.Errorf("the signature in %s is not the helper's: %v", d.namespace, err)
		}
	}
	if want := ssh.FingerprintSHA256(w.read.PublicKey()); w.co.tokenKeys[0] != want {
		t.Errorf("the call token names %s, want the read key, %s", w.co.tokenKeys[0], want)
	}
	if s := w.state(t); !s.Published || s.NewAccount || s.Head == nil || s.Head.Version != 1 || s.Head.Hash != policydoc.Hash(object) {
		t.Errorf("the state after the first publish is %+v", s)
	}
	if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the saved pair is still there after the coordinator accepted it: %v", err)
	}
	if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, []string{"sign-first-publish"}) {
		t.Errorf("the owner was asked %v (%v), want 1 approval, for the pair, because the read key signs the call token", got, err)
	}
}

// TestAFailedUploadSendsTheSavedPairWithANewToken holds that the retry asks the helper for nothing, because a helper that
// keeps a baseline would refuse to sign version 1 again.
func TestAFailedUploadSendsTheSavedPairWithANewToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("publish succeeded against a coordinator that is down")
	}
	if s := w.state(t); s.Published || !s.NewAccount {
		t.Errorf("a failed upload left %+v, want state unchanged", s)
	}
	w.co.downPublish.Store(false)
	w.admin.In = strings.NewReader("n\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if got := w.asked(t); !slices.Equal(got, firstAsked) {
		t.Errorf("the helper was asked %v, want %v: the pair once, and nothing for the retry", got, firstAsked)
	}
	if len(w.co.requests) != 1 || !w.state(t).Published {
		t.Errorf("the coordinator took %d requests, and the state is %+v", len(w.co.requests), w.state(t))
	}
}

func fidoPair(t *testing.T) (sk, plain string) {
	t.Helper()
	k, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0)
	if err != nil {
		t.Fatal(err)
	}
	crypto, ok := k.PublicKey().(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("the FIDO key has no crypto public key")
	}
	twin, err := ssh.NewPublicKey(crypto.CryptoPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	line := func(pk ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) }
	return line(k.PublicKey()), line(twin)
}

// TestFirstPublishRefusals is the table of everything that stops the first publish. A refusal before the owner has
// confirmed anything must have had the helper answer only `pub` and `seal-pub`, which prompt for nothing.
func TestFirstPublishRefusals(t *testing.T) {
	t.Parallel()
	sk, plain := fidoPair(t)
	refusedAsInvalid := func(_ *testing.T, w *world) {
		w.co.refuse.Store(true)
		w.co.refusal.Store(int32(ownerv1.Refusal_REFUSAL_INVALID))
	}
	tests := []struct {
		name      string
		fault     string
		mutate    func(*keys.State)
		prepare   func(t *testing.T, w *world)
		want      []string
		inOrder   []string
		absent    []string
		wantErr   error
		helperRan bool
		asked     []string
		requests  int
		saved     bool
	}{
		{name: "a policy is published with no head", mutate: func(s *keys.State) { s.Published = true }, want: []string{"no head"}},
		{name: "a head is recorded with no published policy", mutate: func(s *keys.State) { s.Head = &keys.Head{Version: 1, Threshold: 1} }, want: []string{"no head"}},
		{name: "a device that did not make the account, as a joining device before its first head", mutate: func(s *keys.State) {
			s.NewAccount, s.Keys = false, s.Keys[1:2]
		}, wantErr: errJoinUnfinished, want: []string{"tilism init --device-token-file"}},
		{name: "a device that did not make an account and holds none", mutate: func(s *keys.State) {
			s.NewAccount, s.Tenant = false, ""
		}, wantErr: keys.ErrNoAccount, want: []string{"tilism init owner"}},
		{name: "a CA pin that the coordinator's chain does not meet", wantErr: dial.ErrPinMismatch, want: []string{"nothing was signed"},
			mutate: func(s *keys.State) { s.CoordinatorPin = "ca-sha256:" + strings.Repeat("0", 64) }},
		{name: "a device that has 1 recovery key of 2", want: []string{"tilism init owner"}, wantErr: keys.ErrBackupWaiting, mutate: func(s *keys.State) {
			s.Keys = slices.DeleteFunc(s.Keys, func(k keys.Key) bool { return k.Label == "backup-1" })
		}},
		{name: "2 recovery keys that are a key and its FIDO twin", wantErr: keys.ErrRecoveryKeyIsAnother, mutate: func(s *keys.State) {
			s.Keys[2].Pub, s.Keys[3].Pub = sk, plain
		}},
		{name: "a recovery key that is the FIDO twin of an admin key", wantErr: keys.ErrRecoveryKeyIsAnother, mutate: func(s *keys.State) {
			s.Keys[0].Pub, s.Keys[2].Pub = sk, plain
		}},
		{name: "a recovery key that is this device's read key", wantErr: keys.ErrRecoveryKeyIsAnother, want: []string{"same key as this device's read key"},
			mutate: func(s *keys.State) { s.Keys[2].Pub = s.ReadKey }},
		{name: "a life of 0 on the publisher", prepare: func(_ *testing.T, w *world) { w.life = 0 }, wantErr: ErrLife},
		{name: "a policy file that has an error", prepare: func(t *testing.T, w *world) { w.writePolicy(t, "hosts: {}\ntenant: x\n") }, want: []string{"nothing was signed"}},
		{name: "a policy that names a server", prepare: func(t *testing.T, w *world) { w.writePolicy(t, "hosts: {web1: {}}\n") },
			want: []string{"nothing was signed", "names 1 servers", "tilism host add"}},
		{name: "no policy file", prepare: func(t *testing.T, w *world) {
			if err := os.Remove(filepath.Join(w.paths.Owner, policyFile)); err != nil {
				t.Fatal(err)
			}
		}, want: []string{"hosts: {}"}},
		{name: "a helper that declines the pair is never asked for the token", fault: signertest.FaultDecline, wantErr: signer.ErrDeclined, helperRan: true, asked: []string{"sign-first-publish"}},
		{name: "a refused key list is kept, and the way to a new pair is a reset baseline", prepare: func(_ *testing.T, w *world) { w.co.refuse.Store(true) },
			want: []string{"refused the version 1 key list", "forget-first-publish"}, helperRan: true, asked: firstAsked, requests: 1, saved: true},
		{name: "a pair refused as invalid after the recovery keys were replaced names the steps to a new tenant", prepare: refusedAsInvalid,
			mutate: func(s *keys.State) { s.RecoveryReplaced = true },
			want:   []string{"REFUSAL_INVALID", "may name the recovery keys from before this device replaced them"},
			inOrder: []string{"tilism change cancel ", "forget-first-publish", "--drop-account", "tenant create again with these flags: --anchor-key '",
				"import the token of that tenant"},
			helperRan: true, asked: firstAsked, requests: 1, saved: true},
		{name: "a pair refused as invalid with no replacement of the recovery keys keeps the reset of the baseline", prepare: refusedAsInvalid,
			want: []string{"REFUSAL_INVALID", "forget-first-publish"}, absent: []string{"replaced them"}, helperRan: true, asked: firstAsked, requests: 1, saved: true},
		{name: "a refused call token is told apart from a refused pair", prepare: func(_ *testing.T, w *world) { w.co.deny.Store(true) },
			want:      []string{"refused the call token", "refused this device's read key", "anchor must name it", "Ask your operator", "tenant create again with these flags: --anchor-key '", "--anchor-read-key '", "--anchor-threshold 1. The signed pair"},
			helperRan: true, asked: firstAsked, saved: true},
		{name: "an upload that the coordinator fails is told apart from a refused call token", prepare: func(_ *testing.T, w *world) { w.co.downPublish.Store(true) },
			want: []string{"could not be sent", "tilism publish sends it again"}, helperRan: true, asked: firstAsked, saved: true},
		{name: "a service that always holds the policy back with resource_exhausted ends the publish after the retries", prepare: func(_ *testing.T, w *world) { w.co.policyLimited.Store(100) },
			want: []string{"could not be sent", "tilism publish sends it again", "resource_exhausted"}, helperRan: true, asked: firstAsked, requests: 1 + coordinator.LimitRetries, saved: true},
		{name: "an answer of another version than 1 is not recorded", prepare: func(_ *testing.T, w *world) { w.co.version.Store(4) },
			want: []string{"answered version 4"}, helperRan: true, asked: firstAsked, requests: 1, saved: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, tc.fault, tc.mutate)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			before := w.state(t)
			err := w.publish(t)
			if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Fatalf("publish = %v, want an error wrapping %v", err, tc.wantErr)
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			after := 0
			for _, s := range tc.inOrder {
				at := strings.Index(err.Error()[after:], s)
				if at < 0 {
					t.Errorf("the error is %q, want it to say %q after byte %d", err, s, after)
					break
				}
				after += at + len(s)
			}
			for _, s := range tc.absent {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it not to say %q", err, s)
				}
			}
			_, statErr := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
			ran := slices.ContainsFunc(w.helperCalls(t), func(sub string) bool { return sub != "pub" && sub != "seal-pub" })
			switch {
			case ran != tc.helperRan:
				t.Errorf("the helper was asked %q, which is more than pub and seal-pub = %v, want %v", w.helperCalls(t), ran, tc.helperRan)
			case !slices.Equal(w.asked(t), tc.asked) || len(w.co.requests) != tc.requests:
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and %d", w.asked(t), len(w.co.requests), tc.asked, tc.requests)
			case (statErr == nil) != tc.saved:
				t.Errorf("the saved pair exists = %v, want %v", statErr == nil, tc.saved)
			case !reflect.DeepEqual(w.state(t), before):
				t.Errorf("a refusal changed the state: %+v, was %+v", w.state(t), before)
			}
		})
	}
}

func rewritePair(t *testing.T, w *world, edit func(*ownerv1.PublishPolicyRequest)) {
	t.Helper()
	file := filepath.Join(w.paths.Owner, localstate.PendingPublishFile)
	kept, err := changes.Read(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	edit(kept.Pair)
	raw, err := changes.Encode(t.Context(), kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestASavedPairThatTheOwnerStateHasLeftIsNotSent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(t *testing.T, w *world)
		want   string
	}{
		{"a key staged after the failed upload", func(t *testing.T, w *world) {
			other, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := ssh.NewPublicKey(other)
			if err != nil {
				t.Fatal(err)
			}
			s := w.state(t)
			s.Keys = append(s.Keys, keys.Key{Label: "staged", Pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Storage: "device", Kind: "device"})
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
		}, "not the ones that this device holds now"},
		{"a pair that expired", func(_ *testing.T, w *world) {
			w.admin.Now = func() time.Time { return time.Now().Add(2 * DefaultLife) }
		}, "it expired at"},
		{"a pair whose signature is in the other namespace", func(t *testing.T, w *world) {
			rewritePair(t, w, func(req *ownerv1.PublishPolicyRequest) { req.Policy.Sigs = req.Keylist.Sigs })
		}, "is not by the key that signs for this device now"},
		{"a pair with no signature", func(t *testing.T, w *world) {
			rewritePair(t, w, func(req *ownerv1.PublishPolicyRequest) { req.Keylist.Sigs = nil })
		}, "has 0 signatures"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			w.co.downPublish.Store(true)
			if err := w.publish(t); err == nil {
				t.Fatal("publish succeeded against a coordinator that is down")
			}
			tc.change(t, w)
			w.co.downPublish.Store(false)
			before := w.state(t)
			err := w.publish(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "forget-first-publish") {
				t.Fatalf("the retry = %v, want an error saying %q and how to sign a new pair", err, tc.want)
			}
			if !slices.Equal(w.asked(t), firstAsked) || len(w.co.requests) != 0 {
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and none: the retry signs and sends nothing", w.asked(t), len(w.co.requests), firstAsked)
			}
			if _, statErr := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); statErr != nil {
				t.Errorf("the refused pair is gone: %v", statErr)
			}
			if !reflect.DeepEqual(w.state(t), before) || w.state(t).Published {
				t.Errorf("the retry changed the state: %+v, was %+v", w.state(t), before)
			}
		})
	}
}

// listSigners is the label of the admin key that each signature of req's key list verifies under, in the order of the
// signatures. A signature that verifies under 2 keys shows as "a+b", and 1 that verifies under none as "".
func (w *world) listSigners(t *testing.T, req *ownerv1.PublishPolicyRequest) []string {
	t.Helper()
	var out []string
	for _, sig := range req.GetKeylist().GetSigs() {
		var by []string
		for _, k := range w.state(t).Keys {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Pub))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := policydoc.VerifyKeyList(t.Context(), w.verifier, []ssh.PublicKey{pub}, req.GetKeylist().GetObject(), sig); err == nil {
				by = append(by, k.Label)
			}
		}
		out = append(out, strings.Join(by, "+"))
	}
	return out
}

func TestFirstPublishHasEveryAdminKeySignTheKeyListOnItsOwn(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	if err := w.publish(t); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(w.co.requests) != 1 {
		t.Fatalf("the coordinator took %d requests, want 1", len(w.co.requests))
	}
	if got, want := w.listSigners(t, w.co.requests[0]), []string{"mac", "backup-1", "backup-2"}; !slices.Equal(got, want) {
		t.Errorf("the key list is signed by %v, want %v: the device's key first, then the others, each once", got, want)
	}
	if got := w.asked(t); !slices.Equal(got, firstAsked) {
		t.Errorf("the helper was asked %v, want %v", got, firstAsked)
	}
	text := w.out.String()
	for _, s := range []string{"phone is another device's key", "Signing the list of your keys with backup-1, which lets it recover your account."} {
		if !strings.Contains(text, s) {
			t.Errorf("the owner was told %q, want it to say %q", text, s)
		}
	}
	published, notice := strings.Index(text, "Published your policy."), strings.Index(text, "Move the recovery key's file, "+w.backupFile)
	if published < 0 || notice < published {
		t.Errorf("the notice about the recovery key's file is at %d and the publish's success at %d, want the notice after it", notice, published)
	}
}

func removeKeyFile(t *testing.T, path string) (restore func()) {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the key file of a world, in the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.WriteFile(path, raw, 0o600); err != nil { //nolint:gosec // G703: the key file of a world, in the test's own directory
			t.Fatal(err)
		}
	}
}

// TestAFirstPublishThatARecoveryKeyDoesNotSignKeepsThePairAndAsksOnlyTheKeysThatHaveNotSigned holds that the helper signs the
// pair before any recovery key is asked, and that the rerun never asks the helper, which keeps a baseline and would refuse
// version 1 a second time.
func TestAFirstPublishThatARecoveryKeyDoesNotSignKeepsThePairAndAsksOnlyTheKeysThatHaveNotSigned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		mutate     func(*keys.State)
		prepare    func(t *testing.T, w *world) (fix func())
		keptBy     []string
		backupAsks int
		want       []string
	}{
		{name: "a passphrase program that fails",
			prepare: func(t *testing.T, w *world) func() {
				w.askpassFails(t)
				return func() { giveAnswer(t, w.backupPub, backupPassphrase) }
			},
			keptBy: []string{"mac"}, want: []string{"backup-1 did not sign the key list", "Nothing was published", "kept with the pair", "asks only the keys that have not signed"}},
		{name: "a recovery key whose file was moved offline",
			prepare: func(t *testing.T, w *world) func() { return removeKeyFile(t, w.backupFile) },
			keptBy:  []string{"mac"}, want: []string{"backup-1 did not sign the key list", "its key file ", "keys/backup-1 is not there", "Put the file back", "forget-first-publish", "tilism change cancel c-"}},
		{name: "the second recovery key's file moved offline, after the first signed",
			prepare: func(t *testing.T, w *world) func() {
				return removeKeyFile(t, filepath.Join(filepath.Dir(w.backupFile), "backup-2"))
			},
			keptBy: []string{"mac", "backup-1"}, backupAsks: 1, want: []string{"backup-2 did not sign the key list", "keys/backup-2 is not there"}},
		{name: "a recovery key in a security key that is not plugged in",
			mutate: func(s *keys.State) {
				i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "backup-2" })
				s.Keys[i].Storage = signer.StorageSK
				s.Keys[i].Signer = signer.Config{Kind: signer.KindSK, Path: "/nonexistent/backup-2"}
			},
			prepare: func(t *testing.T, w *world) func() {
				path := filepath.Join(filepath.Dir(w.backupFile), "backup-2")
				return func() {
					w.setState(t, func(s *keys.State) {
						i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "backup-2" })
						s.Keys[i].Storage = signer.StorageSoftware
						s.Keys[i].Signer = signer.Config{Kind: signer.KindFile, Path: path}
					})
				}
			},
			keptBy: []string{"mac", "backup-1"}, want: []string{"backup-2 did not sign the key list", "Nothing was published", "kept with the pair"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", tc.mutate, passphraseBackup)
			fix := tc.prepare(t, w)
			before := w.state(t)
			err := w.publish(t)
			if err == nil {
				t.Fatal("publish succeeded with a recovery key that can't sign")
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			kept, readErr := changes.Read(t.Context(), filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
			if readErr != nil {
				t.Fatalf("the pair is not kept: %v", readErr)
			}
			switch {
			case len(kept.Pair.GetPolicy().GetSigs()) != 1 || !slices.Equal(w.listSigners(t, kept.Pair), tc.keptBy):
				t.Errorf("the kept pair has %d signatures of the policy, and its key list is signed by %v, want 1 and %v", len(kept.Pair.GetPolicy().GetSigs()), w.listSigners(t, kept.Pair), tc.keptBy)
			case !slices.Equal(w.asked(t), firstAsked) || len(w.co.requests) != 0:
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and none", w.asked(t), len(w.co.requests), firstAsked)
			case !reflect.DeepEqual(w.state(t), before):
				t.Errorf("a refusal changed the state: %+v, was %+v", w.state(t), before)
			}
			fix()
			w.admin.In = strings.NewReader("n\n")
			if err := w.publish(t); err != nil {
				t.Fatalf("the rerun: %v", err)
			}
			switch {
			case !slices.Equal(w.asked(t), firstAsked) || len(w.co.requests) != 1:
				t.Errorf("after the rerun the helper was asked %v and the coordinator took %d requests, want %v and 1: the helper is never asked again", w.asked(t), len(w.co.requests), firstAsked)
			case !slices.Equal(w.listSigners(t, w.co.requests[0]), []string{"mac", "backup-1", "backup-2"}):
				t.Errorf("the key list that was sent is signed by %v, want every admin key but the other device's", w.listSigners(t, w.co.requests[0]))
			case tc.backupAsks != 0 && w.askpassAsked(t) != tc.backupAsks:
				t.Errorf("backup-1's passphrase was asked %d times over both runs, want %d: the rerun asks only the keys that have not signed", w.askpassAsked(t), tc.backupAsks)
			}
		})
	}
}

func TestAFirstPublishAsksNoRecoveryKeyBeforeTheHelperApproves(t *testing.T) {
	t.Parallel()
	w := newWorld(t, signertest.FaultDecline, nil, passphraseBackup)
	if err := w.publish(t); !errors.Is(err, signer.ErrDeclined) {
		t.Fatalf("publish = %v, want an error wrapping %v", err, signer.ErrDeclined)
	}
	if got := w.asked(t); !slices.Equal(got, firstAsked) || w.askpassAsked(t) != 0 {
		t.Errorf("the helper was asked %v and backup-1's passphrase %d times, want %v and no passphrase before the helper's answer", got, w.askpassAsked(t), firstAsked)
	}
}

func TestAKeptFirstPairThatLacksKeyListSignaturesIsCompletedAndNeverSignedAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil, passphraseBackup)
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("publish succeeded against a coordinator that is down")
	}
	file := filepath.Join(w.paths.Owner, localstate.PendingPublishFile)
	var policySig []byte
	rewritePair(t, w, func(req *ownerv1.PublishPolicyRequest) {
		policySig, req.Keylist.Sigs = req.Policy.Sigs[0], req.Keylist.Sigs[:1]
	})
	kept, err := changes.Read(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	kept.Refused = changes.RefusedFinal
	if err := writeChange(t.Context(), file, kept); err != nil {
		t.Fatal(err)
	}
	w.admin.In = strings.NewReader("n\n")
	if err := w.publish(t); err == nil {
		t.Fatal("the retry succeeded against a coordinator that is down")
	}
	kept, err = changes.Read(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(kept.Pair.GetKeylist().GetSigs()); n != 3 {
		t.Errorf("the kept pair has %d key list signatures after the retry that could not send it, want 3: it is written back before anything is sent", n)
	}
	if kept.Refused != changes.NotRefused {
		t.Errorf("the completed pair is marked refused %q, want none: a refusal of the bytes before the signatures says nothing of these", kept.Refused)
	}
	w.askpassFails(t)
	w.co.downPublish.Store(false)
	if err := w.publish(t); err != nil {
		t.Fatalf("the run that sends the completed pair: %v", err)
	}
	if len(w.co.requests) != 1 {
		t.Fatalf("the coordinator took %d requests, want 1", len(w.co.requests))
	}
	req := w.co.requests[0]
	if got, want := w.listSigners(t, req), []string{"mac", "backup-1", "backup-2"}; !slices.Equal(got, want) {
		t.Errorf("the key list is signed by %v, want %v", got, want)
	}
	if sent := req.GetPolicy().GetSigs(); len(sent) != 1 || !bytes.Equal(sent[0], policySig) || !slices.Equal(w.asked(t), firstAsked) {
		t.Errorf("the policy was signed again: the helper was asked %v", w.asked(t))
	}
}

func TestAKeptFirstPairWithAKeyListSignatureThatIsNotItsKeysIsRefused(t *testing.T) {
	t.Parallel()
	stranger := p256Signer(t)
	tests := []struct {
		name string
		edit func(t *testing.T, req *ownerv1.PublishPolicyRequest)
		want string
	}{
		{"a signature by a key that the policy does not hold", func(t *testing.T, req *ownerv1.PublishPolicyRequest) {
			sig, err := sshsig.Sign(stranger, policydoc.KeyListNamespace, req.Keylist.Object)
			if err != nil {
				t.Fatal(err)
			}
			req.Keylist.Sigs = append(req.Keylist.Sigs, sig)
		}, "is not by the key that signs for this device now"},
		{"the device's signature twice, in place of the backup's", func(_ *testing.T, req *ownerv1.PublishPolicyRequest) {
			req.Keylist.Sigs = [][]byte{req.Keylist.Sigs[0], req.Keylist.Sigs[0]}
		}, "has 2 signatures by 1 keys"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			w.co.downPublish.Store(true)
			if err := w.publish(t); err == nil {
				t.Fatal("publish succeeded against a coordinator that is down")
			}
			rewritePair(t, w, func(req *ownerv1.PublishPolicyRequest) { tc.edit(t, req) })
			w.co.downPublish.Store(false)
			before := w.state(t)
			err := w.publish(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "tilism change cancel c-") {
				t.Fatalf("the retry = %v, want an error saying %q and naming tilism change cancel", err, tc.want)
			}
			if !slices.Equal(w.asked(t), firstAsked) || len(w.co.requests) != 0 {
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and none", w.asked(t), len(w.co.requests), firstAsked)
			}
			if _, statErr := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); statErr != nil {
				t.Errorf("the refused pair is gone: %v", statErr)
			}
			if !reflect.DeepEqual(w.state(t), before) {
				t.Errorf("the retry changed the state: %+v, was %+v", w.state(t), before)
			}
		})
	}
}

func TestALaterPublishKeepsOneKeyListSignatureAndAsksNoBackupKey(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t, passphraseBackup)
	w.askpassFails(t)
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil {
		t.Fatalf("the later publish: %v", err)
	}
	if len(w.co.requests) != 2 {
		t.Fatalf("the coordinator took %d requests, want 2", len(w.co.requests))
	}
	if got, want := w.listSigners(t, w.co.requests[1]), []string{"mac"}; !slices.Equal(got, want) {
		t.Errorf("the key list of the later policy is signed by %v, want %v", got, want)
	}
}
