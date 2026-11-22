package coordinator_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator/agenttest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	tenant    = "123e4567-e89b-42d3-a456-426614174000"
	agentName = "bot"
)

var now = time.Unix(1_800_000_000, 0)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signedRequest(t *testing.T, s ssh.Signer) *commonv1.Signed {
	t.Helper()
	raw, err := canon.Encode(&agentdoc.Request{
		Account: "root", Agent: agentName, Host: "web1", ID: "0123456789abcdef0123456789abcdef", Reason: "the nightly migration",
		Tenant: tenant, TS: uint64(now.Unix()), TTL: 900, //nolint:gosec // G115: a test clock after 1970
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, agentdoc.NamespaceRequest, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: raw, Sig: sig}
}

func TestAgentCreateRequestSaysWhyItWasRefused(t *testing.T) {
	storedAnswer := func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		id, state := "0123456789abcdef0123456789abcdef", ownerv1.RequestState_REQUEST_STATE_PENDING
		return &agentv1.CreateRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Id: &id, State: &state}, nil
	}
	denied := func(name string) func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
		return func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error) {
			return nil, connect.NewError(connect.CodePermissionDenied, name)
		}
	}
	tests := []struct {
		name      string
		headKey   func(agent ssh.Signer) ssh.PublicKey
		answer    func(*agentv1.CreateRequestRequest) (*agentv1.CreateRequestResponse, error)
		wantIs    error
		wantCode  connect.Code
		wantNoErr bool
	}{
		{"a stored request", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, storedAnswer, nil, 0, true},
		{"a key that no agent of the head holds", func(ssh.Signer) ssh.PublicKey { return newSigner(t).PublicKey() }, storedAnswer,
			coordinator.ErrNotAnAgentYet, connect.CodeUnauthenticated, false},
		{"a head that has lapsed", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, denied("Expired"),
			coordinator.ErrAgentPolicyExpired, connect.CodePermissionDenied, false},
		{"a permission that is not about the head", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, denied("Cap"),
			nil, connect.CodePermissionDenied, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent := newSigner(t)
			fake := agenttest.New(t, agenttest.Config{Tenant: tenant, Agent: agentName, Key: tc.headKey(agent), Now: func() time.Time { return now }, Verifier: agenttest.NewVerifier(t)})
			fake.OnCreate(tc.answer)
			sign := func(aud, proc string, body []byte) (string, error) {
				return readauth.MakeCall(agent, aud, proc, body, now)
			}
			_, err := coordinator.AgentCreateRequest(t.Context(), fake.Service(), tenant, sign, signedRequest(t, agent))
			if tc.wantNoErr {
				if err != nil {
					t.Fatalf("AgentCreateRequest = %v, want none", err)
				}
				if calls := fake.Calls(); len(calls) != 1 || calls[0].Header != readauth.CallHeader {
					t.Errorf("the request went as %+v, want 1 call under a call token", calls)
				}
				return
			}
			if connect.CodeOf(err) != tc.wantCode {
				t.Errorf("code = %v (%v), want %v", connect.CodeOf(err), err, tc.wantCode)
			}
			for _, sentinel := range []error{coordinator.ErrNotAnAgentYet, coordinator.ErrAgentPolicyExpired} {
				if got, want := errors.Is(err, sentinel), tc.wantIs != nil && errors.Is(tc.wantIs, sentinel); got != want {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", err, sentinel, got, want)
				}
			}
		})
	}
}

func TestAgentWaitRequestSaysWhyItWasRefused(t *testing.T) {
	pending := ownerv1.RequestState_REQUEST_STATE_PENDING
	tests := []struct {
		name    string
		headKey func(agent ssh.Signer) ssh.PublicKey
		answer  error
		wantIs  []error
		wantNot []error
	}{
		{"a pending request", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, nil, nil,
			[]error{coordinator.ErrNotAnAgentYet, coordinator.ErrAgentPolicyExpired, coordinator.ErrNoSuchRequest}},
		{"a key that no agent of the head holds", func(ssh.Signer) ssh.PublicKey { return newSigner(t).PublicKey() }, nil,
			[]error{coordinator.ErrNotAnAgentYet}, []error{coordinator.ErrAgentPolicyExpired, coordinator.ErrNoSuchRequest}},
		{"a head that has lapsed", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, connect.NewError(connect.CodePermissionDenied, "Expired"),
			[]error{coordinator.ErrAgentPolicyExpired}, []error{coordinator.ErrNotAnAgentYet}},
		{"a permission that is not about the head", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, connect.NewError(connect.CodePermissionDenied, "Cap"),
			nil, []error{coordinator.ErrAgentPolicyExpired, coordinator.ErrNotAnAgentYet}},
		{"a request that is not stored", func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }, connect.NewError(connect.CodeNotFound, "no such request"),
			[]error{coordinator.ErrNoSuchRequest}, []error{coordinator.ErrAgentPolicyExpired, coordinator.ErrNotAnAgentYet}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent := newSigner(t)
			fake := agenttest.New(t, agenttest.Config{Tenant: tenant, Agent: agentName, Key: tc.headKey(agent), Now: func() time.Time { return now }, Verifier: agenttest.NewVerifier(t)})
			signed := signedRequest(t, agent)
			fake.OnWait(func(*agentv1.WaitRequestRequest) (*agentv1.WaitRequestResponse, error) {
				if tc.answer != nil {
					return nil, tc.answer
				}
				return &agentv1.WaitRequestResponse{Request: &ownerv1.AccessRequest{Request: signed, State: pending}}, nil
			})
			sign := func(aud, proc string, _ []byte) (string, error) { return readauth.Make(agent, aud, proc, now) }
			got, err := coordinator.AgentWaitRequest(t.Context(), fake.Service(), tenant, sign, "0123456789abcdef0123456789abcdef", &pending)
			if wantErr := tc.answer != nil || tc.wantIs != nil; (err != nil) != wantErr {
				t.Fatalf("AgentWaitRequest = %v, %v, want an error: %v", got, err, wantErr)
			}
			for _, sentinel := range tc.wantIs {
				if !errors.Is(err, sentinel) {
					t.Errorf("the error is %v, want it to be %v", err, sentinel)
				}
			}
			for _, sentinel := range tc.wantNot {
				if errors.Is(err, sentinel) {
					t.Errorf("the error is %v, and it must not be %v", err, sentinel)
				}
			}
			calls := fake.Calls()
			var body struct {
				ID       string `json:"id"`
				StateWas string `json:"stateWas"`
			}
			if len(calls) != 1 || calls[0].Header != readauth.Header || json.Unmarshal(calls[0].Body, &body) != nil || body.StateWas != pending.String() {
				t.Errorf("the wait went as %+v, want 1 call under a read token that carries the state that was held", calls)
			}
		})
	}
}
