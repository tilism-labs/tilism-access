package commonv1_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestEntrySignatureLimitEqualsTheVerifiers(t *testing.T) {
	if commonv1.MaxEntrySigs != sshsig.MaxSignatures {
		t.Errorf("MaxEntrySigs is %d, but sshsig verifies lists of at most %d", commonv1.MaxEntrySigs, sshsig.MaxSignatures)
	}
}

func TestLargestArmoredSignatureFitsMaxSigBytes(t *testing.T) {
	var key *rsa.PublicKey
	for bits := 2048; ; bits += 8 {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.Add(n, big.NewInt(1))
		pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		if len(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))) > names.MaxKeyLine {
			break
		}
		key = &rsa.PublicKey{N: n, E: 65537}
	}
	if key == nil {
		t.Fatal("no RSA key fits a key line")
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	str := func(b []byte) []byte { return ssh.Marshal(struct{ S []byte }{b}) }
	sigBlob := ssh.Marshal(ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: make([]byte, (key.N.BitLen()+7)/8)})
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, f := range [][]byte{pub.Marshal(), []byte("tlmaccess-grants-delegated"), nil, []byte("sha512"), sigBlob} {
		blob = append(blob, str(f)...)
	}
	enc := base64.StdEncoding.EncodeToString(blob)
	armored := len("-----BEGIN SSH SIGNATURE-----\n") + len(enc) + (len(enc)+69)/70 + len("-----END SSH SIGNATURE-----\n")
	t.Logf("a %d-bit key makes an armored signature of %d bytes", key.N.BitLen(), armored)
	if armored > commonv1.MaxSigBytes {
		t.Errorf("the largest armored signature is %d bytes, over MaxSigBytes %d", armored, commonv1.MaxSigBytes)
	}
}

func TestReportPayloadCapsAreTheFormatCaps(t *testing.T) {
	for _, row := range []struct {
		name         string
		wire, format int
	}{
		{"applied", commonv1.MaxAppliedDocBytes, hostreport.MaxAppliedReport},
		{"logins", commonv1.MaxLoginsDocBytes, hostreport.MaxLoginReport},
		{"claims", commonv1.MaxClaimsDocBytes, hostreport.MaxClaimReport},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.wire != row.format {
				t.Errorf("the payload cap is %d, but hostreport caps the report at %d", row.wire, row.format)
			}
			if n := 64 + commonv1.Base64Len(row.format) + commonv1.Base64Len(commonv1.MaxSigBytes); n > commonv1.DefaultWireMax {
				t.Errorf("the largest report is %d bytes in a message, over the default cap of %d", n, commonv1.DefaultWireMax)
			}
		})
	}
}

func TestProofWireCapIsDerivedFromTheFormat(t *testing.T) {
	if commonv1.MaxProofDocBytes != bundle.MaxSyncProof {
		t.Errorf("MaxProofDocBytes is %d, but bundle caps a sync proof at %d", commonv1.MaxProofDocBytes, bundle.MaxSyncProof)
	}
	sk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	longest := 0
	for range 128 {
		armored, err := sshsig.Sign(signer, bundle.NamespaceSync, []byte("a proof"))
		if err != nil {
			t.Fatal(err)
		}
		longest = max(longest, len(armored))
	}
	if longest != commonv1.MaxProofSigBytes {
		t.Errorf("the longest of 128 P-384 signatures in %s is %d bytes, but MaxProofSigBytes is %d", bundle.NamespaceSync, longest, commonv1.MaxProofSigBytes)
	}
}
