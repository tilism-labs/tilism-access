//go:build unix

package syncd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	spoolwire "github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type joinCoordinator struct {
	ownerv1connect.UnimplementedOwnerServiceHandler
	url, pin string

	mu        sync.Mutex
	registers []*ownerv1.RegisterHostJoinRequest
	polls     []*ownerv1.GetHostJoinAnswerRequest
	confirms  []*ownerv1.ConfirmHostJoinRequest
	register  func(n int) (*ownerv1.RegisterHostJoinResponse, error)
	answer    func(n int) (*ownerv1.GetHostJoinAnswerResponse, error)
	confirm   func(n int) (*ownerv1.ConfirmHostJoinResponse, error)
}

func newJoinCoordinator(t *testing.T, served *tls.Certificate) *joinCoordinator {
	t.Helper()
	c := &joinCoordinator{}
	srv := wire.NewServer()
	ownerv1connect.RegisterOwnerServiceHandler(srv.Connect(), c)
	h, err := wire.Handler(srv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(h)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	if served != nil {
		ts.TLS.Certificates = []tls.Certificate{*served}
	}
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	c.url, c.pin = ts.URL, svc.LeafPin(ts.Certificate().Raw).String()
	return c
}

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCert(t *testing.T, parent *testCert) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "coordinator.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signer, signKey := tpl, key
	if parent == nil {
		tpl.IsCA, tpl.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{c, key}
}

func (c *joinCoordinator) RegisterHostJoin(_ context.Context, req *ownerv1.RegisterHostJoinRequest) (*ownerv1.RegisterHostJoinResponse, error) {
	c.mu.Lock()
	n, script := len(c.registers), c.register
	c.registers = append(c.registers, proto.CloneOf(req))
	c.mu.Unlock()
	if script == nil {
		return &ownerv1.RegisterHostJoinResponse{Handle: "4F7K", Expires: 2_000_000_000}, nil
	}
	return script(n)
}

func (c *joinCoordinator) GetHostJoinAnswer(_ context.Context, req *ownerv1.GetHostJoinAnswerRequest) (*ownerv1.GetHostJoinAnswerResponse, error) {
	c.mu.Lock()
	n, script := len(c.polls), c.answer
	c.polls = append(c.polls, proto.CloneOf(req))
	c.mu.Unlock()
	if script == nil {
		return message2(), nil
	}
	return script(n)
}

func (c *joinCoordinator) ConfirmHostJoin(_ context.Context, req *ownerv1.ConfirmHostJoinRequest) (*ownerv1.ConfirmHostJoinResponse, error) {
	c.mu.Lock()
	n, script := len(c.confirms), c.confirm
	c.confirms = append(c.confirms, proto.CloneOf(req))
	c.mu.Unlock()
	if script != nil {
		return script(n)
	}
	if req.GetRefused() {
		return &ownerv1.ConfirmHostJoinResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED}, nil
	}
	return &ownerv1.ConfirmHostJoinResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED}, nil
}

func (c *joinCoordinator) seen() (registers []*ownerv1.RegisterHostJoinRequest, polls []*ownerv1.GetHostJoinAnswerRequest, confirms []*ownerv1.ConfirmHostJoinRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append(registers, c.registers...), append(polls, c.polls...), append(confirms, c.confirms...)
}

func message2() *ownerv1.GetHostJoinAnswerResponse {
	return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_ANSWERED,
		Yb: bytes.Repeat([]byte{2}, 32), Answer: []byte("the answer"), Tb: bytes.Repeat([]byte{3}, 64)}
}

func recordIn(s ownerv1.HostJoinState) *ownerv1.GetHostJoinAnswerResponse {
	return &ownerv1.GetHostJoinAnswerResponse{State: s}
}

type joinTest struct {
	*fixture
	c     *joinCoordinator
	r     *joinRelay
	logs  *bytes.Buffer
	ctx   context.Context
	clock time.Time
}

func newJoinTest(t *testing.T) *joinTest {
	t.Helper()
	f := newFixture(t)
	side, err := spool.OpenSync(f.base, f.l)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(side.Close)
	logs := &bytes.Buffer{}
	r := newJoinRelay(side, slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), testTiming)
	t.Cleanup(r.dropConn)
	return &joinTest{fixture: f, c: newJoinCoordinator(t, nil), r: r, logs: logs, ctx: t.Context(), clock: time.Now()}
}

func (j *joinTest) offer(n byte) spoolwire.JoinOffer {
	j.t.Helper()
	o := spoolwire.JoinOffer{CoordinatorPin: j.c.pin, CoordinatorURL: j.c.url, Offer: []byte("the offer"),
		SID: bytes.Repeat([]byte{n}, spoolwire.JoinSIDSize), YA: bytes.Repeat([]byte{n}, spoolwire.JoinYSize)}
	if err := j.apply.WriteJoinOffer(o); err != nil {
		j.t.Fatal(err)
	}
	return o
}

func (j *joinTest) outcome(o spoolwire.JoinOutcome) {
	j.t.Helper()
	if err := j.apply.WriteJoinOutcome(o); err != nil {
		j.t.Fatal(err)
	}
}

func (j *joinTest) sendTa(o spoolwire.JoinOffer) {
	j.t.Helper()
	if _, err := j.apply.TakeJoinAnswer(); err != nil {
		j.t.Fatal(err)
	}
	if err := j.apply.RemoveJoinOffer(); err != nil {
		j.t.Fatal(err)
	}
	j.outcome(spoolwire.JoinOutcome{SID: o.SID, TA: bytes.Repeat([]byte{4}, spoolwire.JoinTagSize)})
}

func (j *joinTest) restart() {
	j.r = newJoinRelay(j.r.side, j.r.log, j.r.t)
	j.t.Cleanup(j.r.dropConn)
	j.r.resume(j.clock)
}

func (j *joinTest) steps(n int) { j.stepsEvery(n, time.Second) }

func (j *joinTest) stepsEvery(n int, d time.Duration) {
	for range n {
		j.clock = j.clock.Add(d)
		j.r.step(j.ctx, j.clock)
	}
}

func (j *joinTest) inboxHolds(name string) bool {
	_, err := os.Lstat(j.path("inbox", name))
	return err == nil
}

func secretOf(poll []byte, register *ownerv1.RegisterHostJoinRequest) bool {
	sum := sha256.Sum256(poll)
	return bytes.Equal(sum[:], register.GetPollSecretHash())
}

func TestJoinRelayCarriesACodeFromMessage1ToMessage3AndWritesOnlyWhatTheCoordinatorAnswered(t *testing.T) {
	j := newJoinTest(t)
	var early []string
	j.c.register = func(int) (*ownerv1.RegisterHostJoinResponse, error) {
		if j.inboxHolds(spool.JoinHandleName) {
			early = append(early, "a handle before RegisterHostJoin answered")
		}
		return &ownerv1.RegisterHostJoinResponse{Handle: "4F7K", Expires: 2_000_000_000}, nil
	}
	j.c.answer = func(n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
		if j.inboxHolds(spool.JoinAnswerName) {
			early = append(early, "an answer before the record held one")
		}
		if n == 0 {
			return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CLAIMED}, nil
		}
		return message2(), nil
	}
	o := j.offer(1)

	j.steps(1)
	h, err := j.apply.JoinHandle()
	if err != nil || h.Handle != "4F7K" || h.Expires != 2_000_000_000 || !bytes.Equal(h.SID, o.SID) {
		t.Fatalf("the inbox's handle is %+v, %v, want 4F7K at 2000000000 for the offer's sid", h, err)
	}
	j.steps(1)
	if j.inboxHolds(spool.JoinAnswerName) {
		t.Fatal("a claimed record put an answer in the inbox")
	}
	j.steps(1)
	a, err := j.apply.TakeJoinAnswer()
	want := message2()
	if err != nil || a.Ended || !bytes.Equal(a.SID, o.SID) || !bytes.Equal(a.Answer, want.GetAnswer()) || !bytes.Equal(a.YB, want.GetYb()) || !bytes.Equal(a.TB, want.GetTb()) {
		t.Fatalf("the inbox's answer is %+v, %v, want the record's message 2 for the offer's sid", a, err)
	}
	ta := bytes.Repeat([]byte{4}, spoolwire.JoinTagSize)
	j.outcome(spoolwire.JoinOutcome{SID: o.SID, TA: ta})
	j.steps(3)

	registers, polls, confirms := j.c.seen()
	switch {
	case len(early) > 0:
		t.Fatalf("the relay wrote into the inbox before the coordinator answered: %v", early)
	case len(registers) != 1 || len(polls) != 2 || len(confirms) != 1:
		t.Fatalf("the coordinator got %d registrations, %d polls and %d confirms, want 1, 2 and 1", len(registers), len(polls), len(confirms))
	case polls[0].StateWas != nil || polls[1].GetStateWas() != ownerv1.HostJoinState_HOST_JOIN_STATE_CLAIMED:
		t.Fatalf("the polls held %v and %v, want no state and then CLAIMED", polls[0].StateWas, polls[1].StateWas)
	case !secretOf(polls[1].GetPollSecret(), registers[0]) || !secretOf(confirms[0].GetPollSecret(), registers[0]):
		t.Fatal("a poll or the confirm sent a poll secret whose SHA-256 is not the one registered")
	case !bytes.Equal(confirms[0].GetTa(), ta):
		t.Fatalf("the confirm sent %+v, want the outbox's Ta", confirms[0])
	}
}

func TestJoinRelayWritesNoFileForAnAnswerThatItMayNotRelay(t *testing.T) {
	notFound := connect.NewError(connect.CodeNotFound, "scripted")
	cases := []struct {
		name     string
		register func(j *joinTest) func(int) (*ownerv1.RegisterHostJoinResponse, error)
		answer   func(int) (*ownerv1.GetHostJoinAnswerResponse, error)
		steps    int
		handle   bool
		ended    bool
	}{
		{name: "a handle out of the code alphabet", steps: 1,
			register: func(*joinTest) func(int) (*ownerv1.RegisterHostJoinResponse, error) {
				return func(int) (*ownerv1.RegisterHostJoinResponse, error) {
					return &ownerv1.RegisterHostJoinResponse{Handle: "4f7k", Expires: 2_000_000_000}, nil
				}
			}},
		{name: "a handle that came back after the outbox moved to another code", steps: 1,
			register: func(j *joinTest) func(int) (*ownerv1.RegisterHostJoinResponse, error) {
				return func(int) (*ownerv1.RegisterHostJoinResponse, error) {
					j.offer(2)
					return &ownerv1.RegisterHostJoinResponse{Handle: "4F7K", Expires: 2_000_000_000}, nil
				}
			}},
		{name: "a confirmed record before the server sent message 3", steps: 2, handle: true, ended: true,
			answer: func(int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED}, nil
			}},
		{name: "a record that the coordinator no longer finds", steps: 2, handle: true, ended: true,
			answer: func(int) (*ownerv1.GetHostJoinAnswerResponse, error) { return nil, notFound }},
		{name: "a cancelled record", steps: 2, handle: true, ended: true,
			answer: func(int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED}, nil
			}},
		{name: "an expired record", steps: 2, handle: true, ended: true,
			answer: func(int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				return &ownerv1.GetHostJoinAnswerResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_EXPIRED}, nil
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := newJoinTest(t)
			if tc.register != nil {
				j.c.register = tc.register(j)
			}
			j.c.answer = tc.answer
			o := j.offer(1)
			j.steps(tc.steps)
			if h, err := j.apply.JoinHandle(); (err == nil) != tc.handle || err == nil && !bytes.Equal(h.SID, o.SID) {
				t.Fatalf("the inbox's handle is %+v, %v, want one for the offer's sid: %v", h, err, tc.handle)
			}
			a, err := j.apply.TakeJoinAnswer()
			if tc.ended && (err != nil || !a.Ended || !bytes.Equal(a.SID, o.SID)) || !tc.ended && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the inbox's answer is %+v, %v, want Ended for the offer's sid: %v, and otherwise none", a, err, tc.ended)
			}
		})
	}
}

func TestJoinRelayRegistersUnderACAPinOnlyWhenTheCoordinatorsChainHoldsThePinnedRoot(t *testing.T) {
	root, other := newTestCert(t, nil), newTestCert(t, nil)
	cases := []struct {
		name      string
		chainRoot *testCert
		registers bool
	}{
		{name: "a chain that holds the pinned root", chainRoot: root, registers: true},
		{name: "a chain under another root", chainRoot: other},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := newJoinTest(t)
			leaf := newTestCert(t, tc.chainRoot)
			j.c = newJoinCoordinator(t, &tls.Certificate{Certificate: [][]byte{leaf.cert.Raw, tc.chainRoot.cert.Raw}, PrivateKey: leaf.key})
			j.c.pin = svc.CAPin(root.cert.Raw).String()
			j.offer(1)
			j.steps(1)
			if registers, _, _ := j.c.seen(); (len(registers) == 1) != tc.registers || j.inboxHolds(spool.JoinHandleName) != tc.registers {
				t.Fatalf("the coordinator got %d registrations and the inbox holds a handle: %v, want 1 and a handle: %v",
					len(registers), j.inboxHolds(spool.JoinHandleName), tc.registers)
			}
		})
	}
}

func TestJoinRelayWatchesAPostedTaAndWritesEndedWhenItsJoinIsCancelledOrNotStored(t *testing.T) {
	confirmed, cancelled := ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED, ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED
	cancelAt := func(at int) func(*joinTest, int) (*ownerv1.GetHostJoinAnswerResponse, error) {
		return func(_ *joinTest, n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
			if n < at {
				return recordIn(confirmed), nil
			}
			return recordIn(cancelled), nil
		}
	}
	notFound := connect.NewError(connect.CodeNotFound, "scripted")
	cases := []struct {
		name    string
		confirm func(int) (*ownerv1.ConfirmHostJoinResponse, error)
		after   func(j *joinTest, n int) (*ownerv1.GetHostJoinAnswerResponse, error)
		polls   int
		ended   bool
	}{
		{name: "a confirmed record, polled at 60 s after the confirm and every 60 s to its 1,200 s", polls: 19},
		{name: "a cancel", after: cancelAt(0), polls: 1, ended: true},
		{name: "a cancel at 960 s, after the code's 900 s", after: cancelAt(15), polls: 16, ended: true},
		{name: "a record that has ended", polls: 1,
			after: func(*joinTest, int) (*ownerv1.GetHostJoinAnswerResponse, error) { return nil, notFound }},
		{name: "message 3 leaving the outbox at the third poll", polls: 3,
			after: func(j *joinTest, n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				if n == 2 {
					if err := os.Remove(j.path("outbox", spool.JoinOutcomeName)); err != nil {
						return nil, err
					}
				}
				return recordIn(confirmed), nil
			}},
		{name: "a cancel after a later code's Ta", polls: 1,
			after: func(j *joinTest, _ int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				j.outcome(spoolwire.JoinOutcome{SID: bytes.Repeat([]byte{2}, spoolwire.JoinSIDSize), TA: bytes.Repeat([]byte{4}, spoolwire.JoinTagSize)})
				return recordIn(cancelled), nil
			}},
		{name: "a confirm that answers cancelled", ended: true,
			confirm: func(int) (*ownerv1.ConfirmHostJoinResponse, error) {
				return &ownerv1.ConfirmHostJoinResponse{State: cancelled}, nil
			}},
		{name: "a confirm that finds no record", ended: true,
			confirm: func(int) (*ownerv1.ConfirmHostJoinResponse, error) { return nil, notFound }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := newJoinTest(t)
			j.c.confirm = tc.confirm
			j.c.answer = func(n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				switch {
				case n == 0:
					return message2(), nil
				case tc.after == nil:
					return recordIn(confirmed), nil
				}
				return tc.after(j, n-1)
			}
			o := j.offer(1)
			j.steps(2)
			j.sendTa(o)
			j.steps(1)
			j.stepsEvery(130, 10*time.Second)

			_, polls, confirms := j.c.seen()
			if len(confirms) != 1 || len(polls)-1 != tc.polls {
				t.Fatalf("the coordinator got %d confirms and %d polls after it, want 1 and %d", len(confirms), len(polls)-1, tc.polls)
			}
			for _, p := range polls[1:] {
				if p.GetStateWas() != confirmed {
					t.Fatalf("a poll after the confirm held %v, want CONFIRMED", p.StateWas)
				}
			}
			a, err := j.apply.TakeJoinAnswer()
			if tc.ended && (err != nil || !a.Ended || !bytes.Equal(a.SID, o.SID)) || !tc.ended && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the inbox's answer is %+v, %v, want Ended for the Ta's sid: %v, and otherwise none", a, err, tc.ended)
			}
		})
	}
}

func TestJoinRelayResumesTheCodesThatItKeptAcrossARestart(t *testing.T) {
	cases := []struct {
		name     string
		answer   func(n int) (*ownerv1.GetHostJoinAnswerResponse, error)
		run      func(j *joinTest, o spoolwire.JoinOffer)
		confirms int
		ended    bool
	}{
		{name: "a message 1 left past the code's 900 s",
			answer: func(int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				return recordIn(ownerv1.HostJoinState_HOST_JOIN_STATE_WAITING), nil
			},
			run: func(j *joinTest, _ spoolwire.JoinOffer) {
				j.stepsEvery(20, time.Minute)
				j.restart()
				j.stepsEvery(20, time.Minute)
			}},
		{name: "a restart between Ta and the post of message 3", confirms: 1,
			run: func(j *joinTest, o spoolwire.JoinOffer) {
				j.steps(2)
				j.sendTa(o)
				j.restart()
				j.steps(1)
			}},
		{name: "a restart during the watch, which reads a cancel after it", confirms: 1, ended: true,
			answer: func(n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
				switch n {
				case 0:
					return message2(), nil
				case 1:
					return recordIn(ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED), nil
				}
				return recordIn(ownerv1.HostJoinState_HOST_JOIN_STATE_CANCELLED), nil
			},
			run: func(j *joinTest, o spoolwire.JoinOffer) {
				j.steps(2)
				j.sendTa(o)
				j.steps(1)
				j.stepsEvery(6, 10*time.Second)
				j.restart()
				j.stepsEvery(7, 10*time.Second)
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := newJoinTest(t)
			j.c.answer = tc.answer
			o := j.offer(1)
			tc.run(j, o)

			registers, polls, confirms := j.c.seen()
			if len(registers) != 1 || len(confirms) != tc.confirms {
				t.Fatalf("the coordinator got %d registrations and %d confirms, want 1 and %d", len(registers), len(confirms), tc.confirms)
			}
			for _, p := range polls {
				if !secretOf(p.GetPollSecret(), registers[0]) {
					t.Fatal("a poll sent a poll secret whose SHA-256 is not the one registered")
				}
			}
			for _, c := range confirms {
				if !secretOf(c.GetPollSecret(), registers[0]) {
					t.Fatal("a confirm sent a poll secret whose SHA-256 is not the one registered")
				}
			}
			a, err := j.apply.TakeJoinAnswer()
			if tc.ended && (err != nil || !a.Ended || !bytes.Equal(a.SID, o.SID)) || !tc.ended && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the inbox's answer is %+v, %v, want Ended for the code's sid: %v, and otherwise none", a, err, tc.ended)
			}
			if st, err := os.Lstat(j.path("sync", keptName)); err != nil || st.Mode().Perm() != keptMode {
				t.Fatalf("sync/%s is %v, %v, want a file at %#o", keptName, st, err, keptMode)
			}
		})
	}
}

func TestJoinRelayRegistersNothingForTheOutboxsMessage1WhenItsKeptCodesDoNotRead(t *testing.T) {
	j := newJoinTest(t)
	j.offer(1)
	j.steps(1)
	if err := os.WriteFile(j.path("sync", keptName), []byte("not canon"), keptMode); err != nil {
		t.Fatal(err)
	}
	j.restart()
	j.stepsEvery(20, time.Minute)
	if registers, _, _ := j.c.seen(); len(registers) != 1 {
		t.Fatalf("the coordinator got %d registrations after sync's kept codes were damaged, want the 1 from before", len(registers))
	}

	second := j.offer(2)
	j.steps(1)
	registers, _, _ := j.c.seen()
	if len(registers) != 2 || !bytes.Equal(registers[1].GetSid(), second.SID) {
		t.Fatalf("the coordinator got %d registrations, want a second for the sid of the later message 1", len(registers))
	}
}

func TestJoinRelayPostsMessage3WithThePollSecretOfTheCodeOfItsSid(t *testing.T) {
	j := newJoinTest(t)
	j.c.confirm = func(n int) (*ownerv1.ConfirmHostJoinResponse, error) {
		if n == 0 {
			return nil, connect.NewError(connect.CodeUnavailable, "scripted")
		}
		return &ownerv1.ConfirmHostJoinResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_REFUSED}, nil
	}
	first := j.offer(1)
	j.steps(2)
	j.outcome(spoolwire.JoinOutcome{SID: first.SID, Refused: true})
	j.offer(2)
	j.steps(4)

	registers, _, confirms := j.c.seen()
	switch {
	case len(registers) != 2 || !bytes.Equal(registers[1].GetSid(), bytes.Repeat([]byte{2}, spoolwire.JoinSIDSize)):
		t.Fatalf("the coordinator got %d registrations, want code 1's and then code 2's", len(registers))
	case len(confirms) != 2:
		t.Fatalf("the coordinator got %d confirms, want the failed one and 1 retry, and none after it took one", len(confirms))
	case !confirms[1].GetRefused() || !secretOf(confirms[1].GetPollSecret(), registers[0]):
		t.Fatal("the retried refusal did not go with code 1's poll secret")
	}
}

// No log line may hold the poll secret in any encoding that a log could use, though the relay fails each of its calls
// once, retries, and logs every step at Debug.
func TestJoinRelayKeepsThePollSecretOutOfEveryLogLine(t *testing.T) {
	j := newJoinTest(t)
	failOnce := func(n int) error {
		if n == 0 {
			return connect.NewError(connect.CodeUnavailable, "scripted")
		}
		return nil
	}
	j.c.register = func(n int) (*ownerv1.RegisterHostJoinResponse, error) {
		return &ownerv1.RegisterHostJoinResponse{Handle: "4F7K", Expires: 2_000_000_000}, failOnce(n)
	}
	j.c.answer = func(n int) (*ownerv1.GetHostJoinAnswerResponse, error) {
		if n == 0 {
			return nil, connect.NewError(connect.CodeInternal, "scripted")
		}
		return message2(), nil
	}
	j.c.confirm = func(n int) (*ownerv1.ConfirmHostJoinResponse, error) {
		return &ownerv1.ConfirmHostJoinResponse{State: ownerv1.HostJoinState_HOST_JOIN_STATE_CONFIRMED}, failOnce(n)
	}
	o := j.offer(1)
	j.steps(4)
	j.outcome(spoolwire.JoinOutcome{SID: o.SID, TA: bytes.Repeat([]byte{4}, spoolwire.JoinTagSize)})
	j.steps(2)

	_, polls, confirms := j.c.seen()
	if len(polls) != 2 || len(confirms) != 2 {
		t.Fatalf("the coordinator got %d polls and %d confirms, want 2 of each", len(polls), len(confirms))
	}
	secret := polls[0].GetPollSecret()
	asNumbers, err := json.Marshal([32]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	logged := j.logs.String()
	if strings.Count(logged, "\n") < 6 {
		t.Fatalf("the relay logged %q, which is fewer lines than its failures and steps", logged)
	}
	for _, form := range []string{string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret),
		base64.RawStdEncoding.EncodeToString(secret), base64.URLEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret), string(asNumbers)} {
		if strings.Contains(logged, form) {
			t.Fatalf("a log line holds the poll secret as %q", form)
		}
	}
}
