package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type touchSigner struct {
	ssh.Signer
	signs *int
}

func (s touchSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	*s.signs++
	return s.Signer.Sign(r, data)
}

func publishRecords(t *testing.T) [][]byte {
	t.Helper()
	retire := bundle.NewList(bundle.RecordID([]byte("a record")))
	return [][]byte{
		ownerRecord(t, bundle.Revocation{Add: bundle.NewList(bundle.Target{Key: adminKeyLine(t)})}),
		ownerRecord(t, bundle.Revocation{Add: bundle.NewList(bundle.Target{Key: adminKeyLine(t)})}),
		ownerRecord(t, bundle.Revocation{Retire: retire}),
	}
}

func TestEachRecordOfAPublishTakesOneSignatureOfItsOwn(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	policy, keyList := policyWithHosts(t, "a")
	records := publishRecords(t)
	tests := []struct {
		name string
		sign func(g *Gate) (Signed, error)
		pair int
	}{
		{"SignPublish", func(g *Gate) (Signed, error) {
			return g.SignPublish(Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}, Records: records})
		}, 3},
		{"SignHostCerts then SignApproved", func(g *Gate) (Signed, error) {
			cert := newHostCert(t, "a")
			approval, err := g.SignHostCerts([]*ssh.Certificate{cert}, Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}, Records: records})
			if err != nil {
				return Signed{}, err
			}
			return g.SignApproved(approval, [][]byte{grantsOf(t, policy, "a", cert, nil)})
		}, 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var signs int
			g := New(touchSigner{key, &signs}).WithBaseline(Baseline{Published: true})
			signed, err := tc.sign(g)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.pair + len(records); signs != want {
				t.Errorf("a FIDO key was asked for %d touches, want %d: %d for the other documents and 1 for each of %d records", signs, want, tc.pair, len(records))
			}
			if len(signed.Records) != len(records) {
				t.Fatalf("%d record signatures for %d records", len(signed.Records), len(records))
			}
			for i, rec := range records {
				if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, bundle.NamespaceRevokeOwner, rec, signed.Records[i]); err != nil {
					t.Errorf("the signature of record %d does not verify in the owner record namespace: %v", i, err)
				}
			}
		})
	}
}

func TestAHelperIsRefusedARecordBeforeItRuns(t *testing.T) {
	policy, keyList := policyWithHosts(t)
	records := publishRecords(t)
	tests := []struct {
		name string
		sign func(g *Gate) error
	}{
		{"SignPublish", func(g *Gate) error {
			_, err := g.SignPublish(Publish{Policy: policy, KeyList: keyList, Records: records})
			return err
		}},
		{"SignHostCerts", func(g *Gate) error {
			_, err := g.SignHostCerts(nil, Publish{Policy: policy, KeyList: keyList, Records: records})
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "calls")
			t.Setenv(helperEnv, "1")
			t.Setenv("GORACE", "atexit_sleep_ms=0")
			t.Setenv(signertest.FaultEnv, "")
			t.Setenv(signertest.LogEnv, logPath)
			s, err := signer.Load(context.Background(), signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.sign(New(s).WithBaseline(Baseline{Published: true})); !errors.Is(err, signer.ErrShape) {
				t.Fatalf("%s = %v, want %v", tc.name, err, signer.ErrShape)
			}
			if got, err := signertest.Signing(logPath); err != nil || len(got) != 0 {
				t.Errorf("the helper was asked %v, %v, want no call", got, err)
			}
		})
	}
}
