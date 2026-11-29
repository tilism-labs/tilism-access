package auditlog

import (
	"crypto/ed25519"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	example1     = `{"actor":"agent-m","clear":{"ca":"SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M","cert":"5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e","cert_fp":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","key_id":"agent-m","serial":"42","valid_after":"1700000000","valid_before":"1700003600"},"detail":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","id":"0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b","kind":"cert.issued","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"tenant":"00000000-0000-4000-8000-00000000000a","ts":1700000000123456}` //nolint:gosec // G101: a spec example row whose base64 members match a Telegram key pattern, not a credential
	example1Hash = "fea4895d0b1926cbee5e8f5553adebfb4b9322e9030ac8288d9cbbe8f7154c77"
	example2     = `{"actor":"back\\slash \b\f\r\t / ` + "\x7f" + ` end","detail":"f4Av","id":"0d9e3a5c-7b61-4f0a-8c2d-5e1f9a3b7c42","kind":"revoke","prev_hash":"abababababababababababababababababababababababababababababababab","seq":8,"tenant":"00000000-0000-4000-8000-00000000000b","ts":1794830400987654}`
	example2Hash = "4e10c235fe35879d2da0f6520198105f3c74d175f6d4ef06e463afca38a2f03c"
	exampleHead  = `{"hash":"fea4895d0b1926cbee5e8f5553adebfb4b9322e9030ac8288d9cbbe8f7154c77","seq":1,"tenant":"00000000-0000-4000-8000-00000000000a","ts":1700000000123456}`

	tenantA = "00000000-0000-4000-8000-00000000000a"
	tenantB = "00000000-0000-4000-8000-00000000000b"
)

var example1Issued = CertIssued{
	CA:          "SHA256:+7Mp32er4lydoNiApNjjbYQK0PA6q+yZEYhxADwBN3M",
	Cert:        strings.Repeat("5e", 32),
	CertFP:      "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	KeyID:       "agent-m",
	Serial:      42,
	ValidAfter:  1700000000,
	ValidBefore: 1700003600,
}

func example1Row(t *testing.T) Row {
	t.Helper()
	clear, err := EncodeCertIssued(example1Issued)
	if err != nil {
		t.Fatal(err)
	}
	return Row{
		Actor: "agent-m", Clear: clear, Detail: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", ID: "0b6f3c1e-2a4d-4e8f-9b1a-7c3d5e6f8a9b",
		Kind: KindCertIssued, PrevHash: GenesisHash, Seq: 1, Tenant: tenantA, TS: 1700000000123456,
	}
}

func genesis(tenant string) Head { return Head{Hash: GenesisHash, Tenant: tenant} }

func signer(t *testing.T, n byte) ssh.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = n
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func newVerifier(t *testing.T) *sshsig.OpenSSHVerifier {
	t.Helper()
	scratch := sshsigtest.ScratchDir(t)
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatal(err)
	}
	if keygen, err = filepath.Abs(keygen); err != nil {
		t.Fatal(err)
	}
	v, err := sshsig.NewOpenSSHVerifier(t.Context(), keygen, scratch)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
