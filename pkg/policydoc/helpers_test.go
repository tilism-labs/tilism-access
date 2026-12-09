package policydoc

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func signerN(n int) ssh.Signer {
	seed := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess policydoc test key "), uint32(n))) //nolint:gosec // n is a small test number
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		panic(err)
	}
	return s
}

func keyN(n int) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signerN(n).PublicKey())))
}

func p384N(n int) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p384SignerN(n).PublicKey())))
}

func p384SignerN(n int) ssh.Signer {
	return sshsigtest.P384(fmt.Sprint("tlmaccess policydoc test p384 key ", n))
}

func sealKeyN(n int) string {
	scalar := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("tlmaccess policydoc test seal key "), uint32(n))) //nolint:gosec // n is a small test number
	k, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// pointKey is a seal key in the right spelling and length whose 65 bytes are prefix and 64 zeros, which is no P-256
// point for any prefix.
func pointKey(prefix byte) string {
	return base64.StdEncoding.EncodeToString(append([]byte{prefix}, make([]byte, 64)...))
}

const (
	tenantA = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"
	tenantB = "5e2f0c1d-8a3b-4f6e-b7c9-1d2e3f4a5b6c"
)

func ents[V any](pairs ...Entry[V]) Entries[V] {
	e, err := NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func baseDoc() Doc {
	return Doc{
		Tenant: tenantA, Version: 1, Expires: 2_000_000_000,
		AdminKeys: NewList(
			AdminKey{Key: keyN(1), Label: "laptop", Kind: "se"},
			AdminKey{Key: keyN(2), Label: "phone", Kind: "software"},
			AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"},
		),
		AdminThreshold: 2,
		ReadKeys:       NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: sealKeyN(1)}),

		RoutineCA: keyN(5), RoutineCAOperator: names.OperatorCustomer, CAHost: CAHost{Name: "ca.example.test", RelayKey: keyN(6)},
		NarrowingKey: keyN(7), SyncKeys: NewList(p384N(8)), RoutineSyncHours: 24, BreakGlass: NewList(keyN(9)),

		Hosts: ents(
			Entry[Host]{Name: "s1", Value: Host{
				Names: NewList("s1-alias"), Addrs: NewList("192.0.2.10", "2001:db8::10"), Port: 2222, Tags: NewList("web"),
				Target: "aaraj@s1.example.test", Strict: true, Sudo: true,
				Roles: ents(Entry[Role]{Name: "logs", Value: Role{Account: "logs", Groups: NewList("adm")}}),
			}},
			Entry[Host]{Name: "s2", Value: Host{Addrs: NewList("192.0.2.11"), Tags: NewList("db", "web"), RootAccount: "admin", Target: "aaraj@s2.example.test"}},
		),
		Agents: ents(
			Entry[Agent]{Name: "agent-m", Value: Agent{Key: keyN(10), From: "192.0.2.4/31,198.51.100.7"}},
			Entry[Agent]{Name: "agent-n", Value: Agent{Key: keyN(11)}},
		),
		Roles: ents(
			Entry[Role]{Name: "logs", Value: Role{Account: "logs", Groups: NewList("systemd-journal")}},
			Entry[Role]{Name: "deploy", Value: Role{Account: "deploy", Sudo: NewList("/usr/bin/systemctl restart caddy"),
				SudoAs: ents(Entry[List[string]]{Name: "postgres", Value: NewList("/usr/bin/psql")})}},
		),
		Grants: NewList(
			Grant{Who: "owner", As: "deploy", On: "*"},
			Grant{Who: "agent-m", As: "logs", On: "tag:web", TTL: 1800, Command: "/usr/bin/journalctl"},
			Grant{Who: "agent-m", As: "root", On: "tag:db", Approval: "required", Max: 1800},
			Grant{Who: "agent-m", As: "root", On: "s2", Envelope: true, TTL: 600, Commands: NewList("/usr/bin/id")},
		),
		Delegations: ents(Entry[Delegation]{Name: "ops", Value: Delegation{
			Keys: NewList(keyN(12), keyN(13)), Quorum: 2, Expires: 1_900_000_000,
			Scope: Scope{
				Hosts: NewList("tag:web"), Kinds: NewList("cert"), Accounts: NewList("deploy"), Agents: NewList("agent-m"),
				Commands: NewList("/usr/local/bin/deploy"), MaxTTL: 3600,
			},
		}}),
		Services: Services{
			CoordinatorURL: "https://coordinator.example.test", CoordinatorPin: "sha256:" + strings.Repeat("a", 64),
			CAURL: "https://ca.example.test:8443", CAPin: "sha256:" + strings.Repeat("b", 64),
		},
	}
}

func encoded(t testing.TB, d Doc) []byte {
	t.Helper()
	raw, err := canon.Encode(&d)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

// newVerifier needs a scratch directory whose parents are all closed to other users, which the build container provides
// in TLMACCESS_TEST_SCRATCH. Outside the build image the test is skipped without it, and inside the image it fails, so
// that a change to the container cannot drop these tests unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the tests of Parse cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "policydoc-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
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

func verified(t *testing.T, namespace string, msg []byte, trusted []ssh.PublicKey, signers ...ssh.Signer) sshsig.Verified {
	t.Helper()
	var armored [][]byte
	for _, s := range signers {
		a, err := sshsig.Sign(s, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		armored = append(armored, a)
	}
	v, err := newVerifier(t).VerifyAll(context.WithoutCancel(t.Context()), trusted, namespace, msg, armored, 1)
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	return v
}

func parsed(t *testing.T, d Doc, trust, by []int) Parsed {
	t.Helper()
	keys := func(ns []int) (pubs []ssh.PublicKey, signers []ssh.Signer) {
		for _, n := range ns {
			signers = append(signers, signerN(n))
			pubs = append(pubs, signerN(n).PublicKey())
		}
		return pubs, signers
	}
	trusted, _ := keys(trust)
	_, signers := keys(by)
	p, err := Parse(verified(t, Namespace, encoded(t, d), trusted, signers...))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}
