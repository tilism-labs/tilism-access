// Package audittest is a fake coordination service for the tests of the owner device's check of the activity log, serving
// hash-chained rows under heads that a test audit-head [Key] signed and host documents from [Hosts]. A test makes a
// coordinator that lies by changing what [Log.Answer] or a [Hosts] member returns before it serves it.
package audittest

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/auditlog"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const Tenant = "00000000-0000-4000-8000-00000000000b"

const MaxRows = 1000

// Read is the signer of a read token. The fake takes any token and refuses a call with none.
func Read(_, _ string, _ []byte) (string, error) { return "a read token", nil }

type Key struct{ signer ssh.Signer }

func NewKey(t testing.TB, n byte) Key {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = n
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return Key{s}
}

func (k Key) Line() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.signer.PublicKey())))
}

func (k Key) Sign(t testing.TB, h auditlog.Head) *ownerv1.AuditHead {
	t.Helper()
	payload, sig, err := auditlog.SignHead(k.signer, h)
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.AuditHead{Payload: payload, Sig: sig, Key: k.Line()}
}

// Log is a tenant's activity log, each row chained to the one before it. Its first row has the seq that NewLog was given,
// so a log whose oldest rows were dropped starts above 1.
type Log struct {
	t     testing.TB
	first uint64
	prev  string
	raw   [][]byte
	heads []auditlog.Head
}

// NewLog is an empty log whose first row will have the seq first. A first above 1 names a predecessor that the log does not
// hold.
func NewLog(t testing.TB, first uint64) *Log {
	t.Helper()
	prev := auditlog.GenesisHash
	if first > 1 {
		prev = strings.Repeat("ab", 32)
	}
	return &Log{t: t, first: first, prev: prev}
}

func (l *Log) First() uint64 { return l.first }

func (l *Log) Newest() auditlog.Head { return l.heads[len(l.heads)-1] }

func (l *Log) Head(seq uint64) auditlog.Head { return l.heads[seq-l.first] }

func (l *Log) Raw(seq uint64) []byte { return l.raw[seq-l.first] }

// Add appends a row of kind at the time ts, in UTC microseconds, and returns its seq.
func (l *Log) Add(kind string, ts uint64) uint64 { return l.add(kind, ts, auditlog.Row{}) }

func (l *Log) AddIssued(ts uint64, c auditlog.CertIssued) uint64 {
	clear, err := auditlog.EncodeCertIssued(c)
	if err != nil {
		l.t.Fatal(err)
	}
	return l.add(auditlog.KindCertIssued, ts, auditlog.Row{Clear: clear})
}

func (l *Log) add(kind string, ts uint64, r auditlog.Row) uint64 {
	l.t.Helper()
	seq := l.first + uint64(len(l.raw))
	r.Actor, r.Detail, r.Kind, r.PrevHash, r.Seq, r.Tenant, r.TS = "test", "f4Av", kind, l.prev, seq, Tenant, ts
	r.ID = fmt.Sprintf("00000000-0000-4000-8000-%012x", seq)
	raw, err := auditlog.EncodeRow(r)
	if err != nil {
		l.t.Fatal(err)
	}
	hash := auditlog.HashRow(raw)
	l.raw = append(l.raw, raw)
	l.heads = append(l.heads, r.Head(hash))
	l.prev = hash
	return seq
}

// Trim drops the rows below first, as the retention of a coordinator does: the oldest end only, and the rows above keep their
// hashes. first must be a seq that the log holds.
func (l *Log) Trim(first uint64) {
	l.t.Helper()
	if first < l.first || first >= l.first+uint64(len(l.raw)) {
		l.t.Fatalf("Trim(%d) of a log of seqs %d to %d", first, l.first, l.first+uint64(len(l.raw))-1)
	}
	drop := first - l.first
	l.raw, l.heads, l.first = l.raw[drop:], l.heads[drop:], first
}

// Answer is what a coordinator that holds the log serves for req: the head of the newest row signed by key, the seq of the
// oldest row, and the rows from req's start in ascending order, at most req's limit.
func (l *Log) Answer(key Key, req *ownerv1.ListAuditRowsRequest) *ownerv1.ListAuditRowsResponse {
	l.t.Helper()
	start := 0
	switch {
	case req.SinceTs != nil:
		start = slices.IndexFunc(l.heads, func(h auditlog.Head) bool { return h.TS >= req.GetSinceTs() })
		if start < 0 {
			start = len(l.raw)
		}
	case req.GetFromSeq() > l.first:
		start = int(min(req.GetFromSeq()-l.first, uint64(len(l.raw)))) //nolint:gosec // G115: bounded by the length of the log
	}
	end := min(start+int(min(req.GetLimit(), MaxRows)), len(l.raw))
	return &ownerv1.ListAuditRowsResponse{Head: key.Sign(l.t, l.Newest()), FirstSeq: l.first, Rows: l.raw[start:end]}
}

// Answerer is the coordinator's answer to the n-th ListAuditRows call of a test, counting from 0. An error is the call's
// answer.
type Answerer func(n int, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error)

// Hosts is what the fake serves for the reads of a host's documents. A member that is nil, or that answers (nil, nil), is a
// host that has no such document, answered as not_found.
type Hosts struct {
	Key    func(host string) (*commonv1.Signed, error)
	Report func(host string) (*commonv1.Signed, error)
	Logins func(req *ownerv1.ListLoginReportsRequest) (*ownerv1.ListLoginReportsResponse, error)
}

func Stored(report *commonv1.Signed, receivedAt uint64) *ownerv1.StoredReport {
	return &ownerv1.StoredReport{Report: report, ReceivedAt: receivedAt}
}

// Server is the fake OwnerService. It answers GetCoordinatorKeys and ListAuditRows, the reads of a host's documents from the
// [Hosts] that [Server.ServeHosts] gives it, and Unimplemented for every other procedure.
type Server struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	keys   []string
	answer Answerer

	mu         sync.Mutex
	calls      int
	procedures []string
	hosts      Hosts
}

// Start serves answer for ListAuditRows and the key lines keys as the audit-head keys, over TLS, until the test ends. It returns
// the server and the service that pins it.
func Start(t testing.TB, keys []string, answer Answerer) (*Server, *svc.Service) {
	t.Helper()
	fake := &Server{keys: keys, answer: answer}
	server := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(server.Connect(), fake)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.record(path.Base(r.URL.Path))
		if r.Header.Get(readauth.Header) == "" {
			http.Error(w, "no read token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return fake, s
}

func (s *Server) record(procedure string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.procedures = append(s.procedures, procedure)
}

func (s *Server) Procedures() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.procedures)
}

func (s *Server) GetCoordinatorKeys(context.Context, *ownerv1.GetCoordinatorKeysRequest) (*ownerv1.GetCoordinatorKeysResponse, error) {
	return &ownerv1.GetCoordinatorKeysResponse{AuditHeadKeys: s.keys}, nil
}

func (s *Server) ListAuditRows(_ context.Context, req *ownerv1.ListAuditRowsRequest) (*ownerv1.ListAuditRowsResponse, error) {
	s.mu.Lock()
	n := s.calls
	s.calls++
	s.mu.Unlock()
	return s.answer(n, req)
}

func (s *Server) ServeHosts(h Hosts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts = h
}

func (s *Server) served() Hosts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts
}

func (s *Server) GetHostKey(_ context.Context, req *ownerv1.GetHostKeyRequest) (*ownerv1.GetHostKeyResponse, error) {
	read := s.served().Key
	if read == nil {
		return nil, NotFound()
	}
	doc, err := read(req.GetHost())
	if err != nil || doc == nil {
		return nil, orNotFound(err)
	}
	return &ownerv1.GetHostKeyResponse{KeyDoc: doc}, nil
}

func (s *Server) GetHostReport(_ context.Context, req *ownerv1.GetHostReportRequest) (*ownerv1.GetHostReportResponse, error) {
	read := s.served().Report
	if read == nil {
		return nil, NotFound()
	}
	report, err := read(req.GetHost())
	if err != nil || report == nil {
		return nil, orNotFound(err)
	}
	return &ownerv1.GetHostReportResponse{Report: report, ReceivedAt: 1}, nil
}

func (s *Server) ListLoginReports(_ context.Context, req *ownerv1.ListLoginReportsRequest) (*ownerv1.ListLoginReportsResponse, error) {
	read := s.served().Logins
	if read == nil {
		return nil, NotFound()
	}
	page, err := read(req)
	if err != nil || page == nil {
		return nil, orNotFound(err)
	}
	return page, nil
}

func orNotFound(err error) error {
	if err != nil {
		return err
	}
	return NotFound()
}

func NotFound() error { return connect.NewError(connect.CodeNotFound, "no row yet") }
