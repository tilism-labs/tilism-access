package coordinator_test

import (
	"bytes"
	"context"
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
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func signedAsk(t *testing.T, s ssh.Signer) *commonv1.Signed {
	t.Helper()
	raw, err := canon.Encode(&agentdoc.Ask{
		Account: "deploy", Agent: agentName, Host: "web1", ID: "0123456789abcdef0123456789abcdef", Tenant: tenant,
		TS: uint64(now.Unix()), TTL: 900, //nolint:gosec // G115: a test clock after 1970
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, agentdoc.NamespaceAsk, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: raw, Sig: sig}
}

func TestAgentRequestCertSaysWhatToDoAboutEachAnswer(t *testing.T) {
	cert := []byte("a certificate as the CA made it")
	answer := func(c [][]byte) func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error) {
		return func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error) {
			return &agentv1.RequestCertResponse{Certs: c, NotAfter: uint64(now.Unix()) + 900}, nil //nolint:gosec // G115: a test clock after 1970
		}
	}
	fail := func(code connect.Code, msg string) func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error) {
		return func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error) {
			return nil, connect.NewError(code, msg)
		}
	}
	tests := []struct {
		name    string
		headKey func(agent ssh.Signer) ssh.PublicKey
		answer  func(context.Context, agentdoc.Ask) (*agentv1.RequestCertResponse, error)
		wantIs  error
		want    []byte
	}{
		{"a certificate", agentKey, answer([][]byte{cert}), nil, cert},
		{"a key that no agent of the head holds", func(ssh.Signer) ssh.PublicKey { return newSigner(t).PublicKey() }, answer([][]byte{cert}), coordinator.ErrNotAnAgentYet, nil},
		{"a head that has lapsed", agentKey, fail(connect.CodePermissionDenied, "Expired"), coordinator.ErrAgentPolicyExpired, nil},
		{"the CA's refusal", agentKey, fail(connect.CodePermissionDenied, "Scope"), coordinator.ErrCARefused, nil},
		{"the hosted CA's Released", agentKey, fail(connect.CodePermissionDenied, "Released"), coordinator.ErrCAReleased, nil},
		{"a call that ended with no result", agentKey, fail(connect.CodeUnavailable, "no answer"), coordinator.ErrCertPending, nil},
		{"an answer with 2 certificates", agentKey, answer([][]byte{cert, cert}), nil, nil},
	}
	sentinels := []error{coordinator.ErrNotAnAgentYet, coordinator.ErrAgentPolicyExpired, coordinator.ErrCARefused, coordinator.ErrCAReleased, coordinator.ErrCertPending}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agent := newSigner(t)
			fake := agenttest.New(t, agenttest.Config{Tenant: tenant, Agent: agentName, Key: tc.headKey(agent), Now: func() time.Time { return now }, Verifier: agenttest.NewVerifier(t)})
			fake.OnRequestCert(tc.answer)
			sign := func(aud, proc string, body []byte) (string, error) {
				return readauth.MakeCall(agent, aud, proc, body, now)
			}

			got, err := coordinator.AgentRequestCert(t.Context(), fake.Service(), tenant, sign, signedAsk(t, agent))

			if tc.want != nil && (err != nil || !bytes.Equal(got, tc.want)) {
				t.Fatalf("AgentRequestCert = %q, %v, want the certificate", got, err)
			}
			if tc.want == nil && (err == nil || got != nil) {
				t.Fatalf("AgentRequestCert = %q, %v, want an error and no certificate", got, err)
			}
			for _, sentinel := range sentinels {
				if gotIs, wantIs := errors.Is(err, sentinel), errors.Is(tc.wantIs, sentinel); gotIs != wantIs {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", err, sentinel, gotIs, wantIs)
				}
			}
			if calls := fake.Calls(); len(calls) != 1 || calls[0].Header != readauth.CallHeader {
				t.Errorf("the ask went as %+v, want 1 call under a call token", calls)
			}
		})
	}
}

func agentKey(a ssh.Signer) ssh.PublicKey { return a.PublicKey() }
