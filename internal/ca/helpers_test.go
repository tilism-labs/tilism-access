package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	cav1 "github.com/tilism-labs/tilism-access/pkg/proto/ca/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var epoch = time.Unix(1_800_000_000, 0)

const (
	tenant                                              = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"
	otherTenant                                         = "7d6e5f40-1b2c-4d3e-8f90-a1b2c3d4e5f6"
	askID                                               = "0123456789abcdef0123456789abcdef"
	agentM, agentN, caKey, strayKey, adminKey, relayKey = 1, 2, 3, 4, 5, 6
)

func signerN(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess ca test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

func keyLine(n int) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signerN(n).PublicKey())))
}

func entries[V any](pairs ...policydoc.Entry[V]) policydoc.Entries[V] {
	e, err := policydoc.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func headDoc() policydoc.Doc {
	return policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: 2_000_000_000,
		AdminKeys:      policydoc.NewList(policydoc.AdminKey{Key: keyLine(adminKey), Label: "laptop", Kind: "software"}),
		AdminThreshold: 1,
		RoutineCA:      keyLine(caKey), RoutineCAOperator: names.OperatorCustomer,
		CAHost: policydoc.CAHost{Name: "ca.example.test", RelayKey: keyLine(relayKey)},
		Hosts:  entries(policydoc.Entry[policydoc.Host]{Name: "s1", Value: policydoc.Host{Target: "aaraj@s1.example.test"}}),
		Agents: entries(
			policydoc.Entry[policydoc.Agent]{Name: "agent-m", Value: policydoc.Agent{Key: keyLine(agentM), From: "192.0.2.4/31,198.51.100.7"}},
			policydoc.Entry[policydoc.Agent]{Name: "agent-n", Value: policydoc.Agent{Key: keyLine(agentN)}},
		),
		Roles: entries(policydoc.Entry[policydoc.Role]{Name: "deploy", Value: policydoc.Role{Account: "deploy"}}),
		Grants: policydoc.NewList(
			policydoc.Grant{Who: "agent-m", As: "deploy", On: "s1", TTL: 1800},
			policydoc.Grant{Who: "agent-n", As: "root", On: "s1", Envelope: true, TTL: 600, Commands: policydoc.NewList("/usr/bin/id")},
		),
	}
}

func parseHead(ctx context.Context, v sigdoc.Verifier, d policydoc.Doc) (policydoc.Parsed, error) {
	raw, err := policydoc.Encode(&d)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	sig, err := sshsig.Sign(signerN(adminKey), policydoc.Namespace, raw)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	verified, err := v.VerifyAll(ctx, []ssh.PublicKey{signerN(adminKey).PublicKey()}, policydoc.Namespace, raw, [][]byte{sig}, 1)
	if err != nil {
		return policydoc.Parsed{}, err
	}
	return policydoc.Parse(verified)
}

func mustHead(t *testing.T, v sigdoc.Verifier, d policydoc.Doc) policydoc.Parsed {
	t.Helper()
	p, err := parseHead(t.Context(), v, d)
	if err != nil {
		t.Fatalf("parse the head: %v", err)
	}
	return p
}

func baseAsk() agentdoc.Ask {
	return agentdoc.Ask{Account: "deploy", Agent: "agent-m", Host: "s1", ID: askID, Tenant: tenant, TS: uint64(epoch.Unix()), TTL: 600} //nolint:gosec // a fixed positive time
}

func jobOf(a agentdoc.Ask, by int, agent string) (*cav1.AskJob, error) {
	raw, err := canon.Encode(a)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.Sign(signerN(by), agentdoc.NamespaceAsk, raw)
	if err != nil {
		return nil, err
	}
	return &cav1.AskJob{Agent: agent, Ask: &commonv1.Signed{Payload: raw, Sig: sig}}, nil
}

func mustJob(t *testing.T, a agentdoc.Ask, by int, agent string) *cav1.AskJob {
	t.Helper()
	job, err := jobOf(a, by, agent)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

type fixedHeads struct {
	head policydoc.Parsed
	ok   bool
	err  error
}

func (f fixedHeads) Head(time.Time) (policydoc.Parsed, bool, error) { return f.head, f.ok, f.err }

type revokedIf bool

func (r revokedIf) Revoked(context.Context, policydoc.Doc, agentdoc.Ask, time.Time) (bool, error) {
	return bool(r), nil
}

type countingSigner struct {
	ssh.Signer
	n *atomic.Int32
}

func (c countingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	c.n.Add(1)
	return c.Signer.Sign(rand, data)
}

func newJudge(head policydoc.Parsed, v sigdoc.Verifier, spends Spends, revoked bool, n *atomic.Int32) (*Judge, error) {
	return New(Config{
		Tenant: tenant, Key: countingSigner{signerN(caKey), n}, RelayKey: signerN(relayKey).PublicKey(), Verifier: v,
		Heads: fixedHeads{head: head, ok: true}, Revocations: revokedIf(revoked), Spends: spends,
	})
}

var quiet = slog.New(slog.DiscardHandler)

func openSpends(t *testing.T) *SpendDir {
	t.Helper()
	s, err := OpenSpends(t.Context(), filepath.Join(t.TempDir(), "spends"), epoch, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func scratchDir(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	dir, err := os.MkdirTemp(parent, "ca-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // dir is the directory MkdirTemp just made
	return dir
}

func openVerifier(ctx context.Context, scratch string) (*sshsig.OpenSSHVerifier, error) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return nil, err
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		return nil, err
	}
	return sshsig.NewOpenSSHVerifier(ctx, keygen, scratch)
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	v, err := openVerifier(t.Context(), scratchDir(t))
	if err != nil {
		t.Fatalf("open the verifier: %v", err)
	}
	return v
}

var errHead = errors.Join(errors.New("the head ended"), policydoc.ErrExpired)
