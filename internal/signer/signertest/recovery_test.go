package signertest

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type recoveryKeys struct {
	policy           []byte
	laptop, recovery ssh.Signer
}

func newRecoveryKeys(t *testing.T) recoveryKeys {
	t.Helper()
	var signers [2]ssh.Signer
	var lines [2]string
	for i := range signers {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if signers[i], err = ssh.NewSignerFromKey(priv); err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	d := policydoc.Doc{
		Tenant: recordTenant, Version: 2, Expires: 2_000_000_000, AdminThreshold: 1, Previous: policydoc.Hash([]byte("an earlier policy")),
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: lines[0], Label: "laptop", Kind: "software"},
			policydoc.AdminKey{Key: lines[1], Label: "recovery", Kind: policydoc.KindRecovery}),
	}
	policy, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryKeys{policy: policy, laptop: signers[0], recovery: signers[1]}
}

func signPolicy(t *testing.T, s ssh.Signer, msg []byte) []byte {
	t.Helper()
	sig, err := sshsig.Sign(s, policydoc.Namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestSignRecoveryPublishRefusesWhatARealHelperRefuses(t *testing.T) {
	NeedVerifier(t)
	k := newRecoveryKeys(t)
	good := signPolicy(t, k.recovery, k.policy)
	const refused = recoveryRefused
	for _, row := range []struct {
		name  string
		sigs  [][]byte
		setup func(dir string) error
		want  string
	}{
		{name: "a good signature", sigs: [][]byte{good}},
		{name: "a good signature and the bytes x", sigs: [][]byte{good, []byte("x")}, want: refused},
		{name: "no recovery key's signature", sigs: [][]byte{signPolicy(t, k.laptop, k.policy)}, want: refused},
		{name: "a matched baseline", sigs: [][]byte{good}, want: refused, setup: func(dir string) error {
			return state(dir).write(baselineFile, signedBaseline)
		}},
		{name: "an anchor", sigs: [][]byte{good}, want: refused, setup: func(dir string) error {
			return state(dir).write(anchorFile, "a tenant, a version and a hash")
		}},
		{name: "an open read-token", sigs: [][]byte{good}, want: refused, setup: func(dir string) error { return Open(dir, readTokenCmd) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(StateEnv, dir)
			if row.setup != nil {
				if err := row.setup(dir); err != nil {
					t.Fatal(err)
				}
			}
			in := chunked(slices.Concat(pairOf(policydoc.Namespace, string(k.policy)), pairOf(policydoc.KeyListNamespace, "the key list"),
				[][]byte{chunked(row.sigs...)})...)
			status, stdout, stderr := serve([]string{recoveryCmd}, in)
			approved, err := Approvals(dir)
			if err != nil {
				t.Fatal(err)
			}
			if row.want == "" {
				if status != 0 || strings.Count(stdout, "\n") != 2 || !slices.Equal(approved, []string{recoveryCmd}) {
					t.Errorf("status %d, stdout %q, stderr %q, approvals %v, want 2 signature lines and 1 approval", status, stdout, stderr, approved)
				}
				return
			}
			if status != 1 || stdout != "" || !strings.HasPrefix(stderr, row.want) || len(approved) != 0 {
				t.Errorf("status %d, stdout %q, stderr %q, approvals %v, want status 1, nothing signed, no approval and stderr from %q", status, stdout, stderr, approved, row.want)
			}
		})
	}
}

// A helper with no state directory can't keep the baseline that the call stores, and a helper that has this call has `follow`, which a
// helper with no state answers with `unknown command`.
func TestSignRecoveryPublishWithNoStateIsUnknownCommand(t *testing.T) {
	t.Setenv(StateEnv, "")
	status, stdout, stderr := serve([]string{recoveryCmd}, nil)
	if status != 2 || stdout != "" || !strings.HasPrefix(stderr, "unknown command") {
		t.Errorf("status %d, stdout %q, stderr %q, want status 2, nothing signed and unknown command", status, stdout, stderr)
	}
}
