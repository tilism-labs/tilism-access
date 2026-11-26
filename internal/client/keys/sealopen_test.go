package keys

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const openVectorSeal = `{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}`

func seededSigner(t *testing.T, seed byte) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func vectorInvite(t *testing.T, admin ssh.Signer) agentdoc.VerifiedInvite {
	t.Helper()
	inv := agentdoc.Invite{
		Agent: "agent-m", Expires: 1_700_000_900, InviteID: strings.Repeat("1f", 16), InviteKey: keyLine(seededSigner(t, 1).PublicKey()),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", TS: 1_700_000_000,
		Commits: canon.NewList(
			agentdoc.CommitEntry{Commit: "730456d9225e77c25cfa995b15656a65376464cc23e42b054c17decef88820bb", Device: "laptop"},
			agentdoc.CommitEntry{Commit: "9d8604c83d6528dadb18d0a7fe116db6cbde5d3ef6a7c4966dda32872f81041e", Device: "phone"},
		),
	}
	raw, err := canon.Encode(&inv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(admin, agentdoc.NamespaceInvite, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := agentdoc.VerifyInvite(t.Context(), newVerifier(t), []ssh.PublicKey{admin.PublicKey()}, inv.Tenant, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

// newVerifier is the dual verifier of the build image. Outside the image the test is skipped, and inside it the test
// fails, so that a change to the container cannot drop it unnoticed.
func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	parent := os.Getenv("TLMACCESS_TEST_SCRATCH")
	if parent == "" {
		if os.Getenv("TILISM_BUILD_IMAGE") == "1" {
			t.Fatal("TLMACCESS_TEST_SCRATCH is not set in the build image, so the real verifier cannot run")
		}
		t.Skip("TLMACCESS_TEST_SCRATCH is not set: run the tests through make, which gives the build container a private scratch directory")
	}
	scratch, err := os.MkdirTemp(parent, "keys-test-") //nolint:usetesting // t.TempDir is under /tmp, which the verifier refuses
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(scratch) }) //nolint:gosec // scratch is the directory MkdirTemp just made
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatalf("NewOpenSSHVerifier: %v", err)
	}
	return v
}

func TestOpenOwnSealOpensTheOpenVectorWithTheStoredSealKey(t *testing.T) {
	admin := seededSigner(t, 3)
	tests := []struct {
		name    string
		swap    bool
		helper  bool
		wantErr string
	}{
		{"the sealed seal key that the state records", false, false, ""},
		{"a sealed file that holds another key", true, false, "is not the seal key that state.json records"},
		{"a device whose seal key its signer helper holds, with no sealed file", false, true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.saveWithReadKey(t, []Key{skKey(w)})
			var draws int
			w.admin.SealKeys = drawsOf(&draws, scalarKey(t, 0x02))
			s := w.ownerState(t)
			if _, err := w.admin.EnsureSealKey(t.Context(), w.paths.Owner, &s, nil); err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(t.TempDir(), "helper-calls")
			if tc.helper {
				t.Setenv(signertest.SealPubEnv, s.SealKey)
				t.Setenv(signertest.SealKeyEnv, signertest.SealKeySetting(scalarKey(t, 0x02)))
				t.Setenv(signertest.LogEnv, logPath)
				mac := execKeyOf(t, strings.Fields(helper(t)), signer.StorageSoftware)
				mac.Label = "laptop"
				s.Keys = []Key{mac}
				if err := os.Remove(filepath.Join(w.paths.Owner, SealedSealKeyFile)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.swap {
				if err := os.Remove(filepath.Join(w.paths.Owner, SealedSealKeyFile)); err != nil {
					t.Fatal(err)
				}
				w.admin.SealKeys = drawsOf(&draws, scalarKey(t, 0x04))
				if _, err := w.admin.ensureSealKey(t.Context(), w.paths.Owner, os.Geteuid(), w.stores, func(string) bool { return false }); err != nil {
					t.Fatal(err)
				}
			}
			_, phone := newReadKeyPair(t)
			head := policydoc.Doc{Version: 7, ReadKeys: policydoc.NewList(
				policydoc.ReadKey{Key: s.ReadKey, Device: "laptop", SealKey: sealKeyOf(scalarKey(t, 0x02).PublicKey())},
				policydoc.ReadKey{Key: keyLine(phone), Device: "phone", SealKey: sealKeyOf(scalarKey(t, 0x03).PublicKey())},
			)}
			nonce, err := w.admin.OpenOwnSeal(t.Context(), w.paths.Owner, s, vectorInvite(t, admin), head, []byte(openVectorSeal))
			switch {
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("OpenOwnSeal = %x, %v; want a refusal that says %q", nonce, err, tc.wantErr)
			case tc.wantErr == "" && (err != nil || !bytes.Equal(nonce, bytes.Repeat([]byte{0x11}, 32))):
				t.Errorf("OpenOwnSeal = %x, %v; want laptop's E, 32 bytes that are each 11", nonce, err)
			}
			calls, _ := os.ReadFile(logPath) //nolint:gosec // G304: the log of the test's own helper
			if tc.helper && strings.Count("\n"+string(calls), "\nopen-seal") != 1 {
				t.Errorf("the helper was asked %q, want 1 open-seal", calls)
			}
		})
	}
}
