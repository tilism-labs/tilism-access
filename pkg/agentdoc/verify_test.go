package agentdoc

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// newVerifier returns the coordinator's verifier with the scratch directory in TLMACCESS_TEST_SCRATCH, every directory
// above which must be closed to other users. Outside the build image the test is skipped without it, and inside the
// image it fails, so that a change to the container cannot drop these tests unnoticed.
func newVerifier(t testing.TB) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of Verify cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "agentdoc-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	keygen, err = filepath.Abs(keygen)
	if err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

type kind struct {
	name      string
	namespace string
	raw       []byte
	max       int
	verify    func(context.Context, sigdoc.Verifier, Expect, []byte, []byte) error
}

func kinds(t testing.TB) []kind {
	return []kind{
		{"request", NamespaceRequest, encode(t, baseRequest()), MaxRequest, func(ctx context.Context, v sigdoc.Verifier, e Expect, p, s []byte) error {
			_, err := VerifyRequest(ctx, v, e, p, s)
			return err
		}},
		{"ask", NamespaceAsk, encode(t, baseAsk()), MaxAsk, func(ctx context.Context, v sigdoc.Verifier, e Expect, p, s []byte) error {
			_, err := VerifyAsk(ctx, v, e, p, s)
			return err
		}},
	}
}

func TestVerifyAcceptsADocumentOnlyInItsOwnNamespace(t *testing.T) {
	v := newVerifier(t)
	agent := agentSigner(t)
	ks := kinds(t)
	for _, row := range []struct {
		name      string
		k         kind
		namespace string
		want      error
	}{
		{"a request in its own namespace", ks[0], NamespaceRequest, nil},
		{"an ask in its own namespace", ks[1], NamespaceAsk, nil},
		{"a request in the ask's namespace", ks[0], NamespaceAsk, sshsig.ErrNamespace},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(agent, row.namespace, row.k.raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := row.k.verify(t.Context(), v, expect(agent.PublicKey()), row.k.raw, sig); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func expect(key ssh.PublicKey) Expect {
	return Expect{Key: key, Tenant: baseAsk().Tenant, Agent: baseAsk().Agent}
}

func TestVerifyRefusesADocumentForAnotherTenantOrAgent(t *testing.T) {
	v := newVerifier(t)
	agent := agentSigner(t)
	for _, k := range kinds(t) {
		sig, err := sshsig.Sign(agent, k.namespace, k.raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			name string
			edit func(*Expect)
		}{
			{"another tenant", func(e *Expect) { e.Tenant = "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77" }},
			{"another agent", func(e *Expect) { e.Agent = "agent-n" }},
		} {
			t.Run(k.name+" for "+row.name, func(t *testing.T) {
				e := expect(agent.PublicKey())
				row.edit(&e)
				if err := k.verify(t.Context(), v, e, k.raw, sig); !errors.Is(err, bundle.ErrScope) {
					t.Errorf("got %v, want %v", err, bundle.ErrScope)
				}
			})
		}
	}
}

type refuseAll struct{ t *testing.T }

func (r refuseAll) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	r.t.Error("the verifier was asked to check a payload over its cap")
	return sshsig.Verified{}, errors.New("asked")
}

func TestVerifyRefusesAPayloadOverItsCapBeforeAskingTheVerifier(t *testing.T) {
	for _, k := range kinds(t) {
		t.Run(k.name, func(t *testing.T) {
			big := make([]byte, k.max+1)
			if err := k.verify(t.Context(), refuseAll{t}, expect(agentSigner(t).PublicKey()), big, []byte("sig")); !errors.Is(err, bundle.ErrLimit) {
				t.Errorf("got %v, want %v", err, bundle.ErrLimit)
			}
		})
	}
}

type failingVerifier struct{ calls *int }

func (f failingVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	*f.calls++
	return sshsig.Verified{}, sshsig.ErrCannotVerify
}

func TestVerifyByAnyAgentTriesEachAgentAndStopsWhenTheVerifierFails(t *testing.T) {
	good, other := agentSigner(t), seededSigner(t, seedOther)
	agent := func(name string, key ssh.Signer) policydoc.Entry[policydoc.Agent] {
		return policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: keyLine(key, "")}}
	}
	tests := []struct {
		name   string
		agents []policydoc.Entry[policydoc.Agent]
		failed bool
		want   error
		calls  int
	}{
		{"the agent whose key signed it", []policydoc.Entry[policydoc.Agent]{agent("agent-a", other), agent("agent-m", good)}, false, nil, 0},
		{"2 agents with 1 key, the later one named", []policydoc.Entry[policydoc.Agent]{agent("agent-a", good), agent("agent-m", good)}, false, nil, 0},
		{"an agent whose key line does not parse", []policydoc.Entry[policydoc.Agent]{{Name: "agent-a", Value: policydoc.Agent{Key: "no key"}}, agent("agent-m", good)}, false, nil, 0},
		{"no agent has the key", []policydoc.Entry[policydoc.Agent]{agent("agent-a", other), agent("agent-m", other)}, false, ErrNoAgent, 0},
		{"a verifier that did not run", []policydoc.Entry[policydoc.Agent]{agent("agent-a", good), agent("agent-m", good)}, true, sshsig.ErrCannotVerify, 1},
	}
	openssh := newVerifier(t)
	payload := encode(t, baseRequest())
	sig, err := sshsig.Sign(good, NamespaceRequest, payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			agents, err := policydoc.NewEntries(tc.agents...)
			if err != nil {
				t.Fatal(err)
			}
			var v sigdoc.Verifier = openssh
			calls := 0
			if tc.failed {
				v = failingVerifier{&calls}
			}
			tenant := baseRequest().Tenant
			got, err := VerifyByAnyAgent(t.Context(), v, policydoc.Doc{Tenant: tenant, Agents: agents}, tenant, payload, sig)
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Errorf("VerifyByAnyAgent = %v after %d calls of the failing verifier, want %v after %d", err, calls, tc.want, tc.calls)
			}
			if err == nil && got.Agent != "agent-m" {
				t.Errorf("the request is of agent %q, want the agent-m that it names", got.Agent)
			}
		})
	}
}
