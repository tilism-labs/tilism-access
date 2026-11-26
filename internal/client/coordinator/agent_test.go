package coordinator

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type agentFake struct {
	agentv1connect.UnimplementedAgentServiceHandler
	answer func() (*agentv1.AgentServiceGetPolicyResponse, error)

	mu      sync.Mutex
	version uint64
	header  string
}

func (f *agentFake) GetPolicy(_ context.Context, req *agentv1.AgentServiceGetPolicyRequest) (*agentv1.AgentServiceGetPolicyResponse, error) {
	f.mu.Lock()
	f.version = req.GetVersion()
	f.mu.Unlock()
	return f.answer()
}

func (f *agentFake) asked() (version uint64, header string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.version, f.header
}

func startAgentFake(t *testing.T, f *agentFake) *svc.Service {
	t.Helper()
	return startAgentFakeWith(t, f, nil)
}

func startAgentFakeWith(t *testing.T, f *agentFake, connState func(net.Conn, http.ConnState)) *svc.Service {
	t.Helper()
	return startReadFake(t, func(s *wire.Server) { agentv1connect.RegisterAgentServiceHandler(s.Connect(), f) }, func(header string) {
		f.mu.Lock()
		f.header = header
		f.mu.Unlock()
	}, connState)
}

func startReadFake(t *testing.T, register func(*wire.Server), saw func(header string), connState func(net.Conn, http.ConnState)) *svc.Service {
	t.Helper()
	return startFake(t, readauth.Header, register, saw, connState)
}

func startFake(t *testing.T, tokenHeader string, register func(*wire.Server), saw func(header string), connState func(net.Conn, http.ConnState)) *svc.Service {
	t.Helper()
	server := wire.NewServer()
	register(server)
	next, err := wire.Handler(server)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get(tokenHeader)
		saw(header)
		if header == "" {
			http.Error(w, "no token in "+tokenHeader, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	}))
	ts.EnableHTTP2 = true
	ts.Config.ConnState = connState
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s, err := svc.New(ts.URL, svc.LeafPin(ts.Certificate().Raw).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAgentGetPolicySaysWhyItWasRefused(t *testing.T) {
	const tenant = "11111111-2222-4333-8444-555555555555"
	entry := &commonv1.Entry{Object: []byte("policy")}
	tests := []struct {
		name      string
		answer    func() (*agentv1.AgentServiceGetPolicyResponse, error)
		wantOK    bool
		wantErrIs error
		notErrIs  error
		wantErr   bool
	}{
		{name: "a policy", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return &agentv1.AgentServiceGetPolicyResponse{Policy: entry}, nil
		}, wantOK: true},
		{name: "a lapsed policy", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return nil, connect.NewError(connect.CodePermissionDenied, "Expired")
		}, wantErrIs: ErrAgentPolicyExpired, notErrIs: ErrNotAnAgentYet},
		{name: "a key that is no agent's", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return nil, connect.NewError(connect.CodeUnauthenticated, "no such agent")
		}, wantErrIs: ErrNotAnAgentYet, notErrIs: ErrAgentPolicyExpired},
		{name: "a version that is not stored", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return nil, connect.NewError(connect.CodeNotFound, "no version")
		}},
		{name: "an answer with no policy", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return &agentv1.AgentServiceGetPolicyResponse{}, nil
		}, wantErr: true, notErrIs: ErrNotAnAgentYet},
		{name: "a failure of the service", answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
			return nil, connect.NewError(connect.CodeInternal, "boom")
		}, wantErr: true, notErrIs: ErrAgentPolicyExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &agentFake{answer: tc.answer}
			s := startAgentFake(t, f)
			sign := func(_, _ string, _ []byte) (string, error) { return "a read token", nil }
			got, ok, err := AgentGetPolicy(t.Context(), s, tenant, sign, 7)
			if wantErr := tc.wantErr || tc.wantErrIs != nil; (err != nil) != wantErr {
				t.Fatalf("AgentGetPolicy error = %v, want an error: %v", err, wantErr)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Errorf("the error is %v, want it to be %v", err, tc.wantErrIs)
			}
			if tc.notErrIs != nil && errors.Is(err, tc.notErrIs) {
				t.Errorf("the error is %v, and it must not be %v", err, tc.notErrIs)
			}
			if ok != tc.wantOK || (ok && got.GetObject() == nil) {
				t.Errorf("AgentGetPolicy ok = %v with entry %v, want ok %v", ok, got, tc.wantOK)
			}
			if version, header := f.asked(); version != 7 || header == "" {
				t.Errorf("the service was asked for version %d with the read header %q, want version 7 and a token", version, header)
			}
		})
	}
}

func TestACallLeavesNoConnectionOpen(t *testing.T) {
	var mu sync.Mutex
	states := map[net.Conn]http.ConnState{}
	f := &agentFake{answer: func() (*agentv1.AgentServiceGetPolicyResponse, error) {
		return &agentv1.AgentServiceGetPolicyResponse{Policy: &commonv1.Entry{Object: []byte("policy")}}, nil
	}}
	s := startAgentFakeWith(t, f, func(c net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		states[c] = state
	})
	sign := func(_, _ string, _ []byte) (string, error) { return "a read token", nil }
	if _, _, err := AgentGetPolicy(t.Context(), s, "11111111-2222-4333-8444-555555555555", sign, 7); err != nil {
		t.Fatal(err)
	}
	open := func() (open, all int) {
		mu.Lock()
		defer mu.Unlock()
		for _, state := range states {
			if state != http.StateClosed {
				open++
			}
		}
		return open, len(states)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		n, all := open()
		if all > 0 && n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of the %d connections of the call are still open after it returned", n, all)
		}
	}
}
