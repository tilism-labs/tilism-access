package gate

import (
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestOnlyTheBatchesWaitForTheFollow(t *testing.T) {
	policy, keyList := policyWithHosts(t, "a")
	request := Publish{Policy: policy, KeyList: keyList, Grants: [][]byte{grantsFor(t, policy, "a")}}
	for _, row := range []struct {
		name string
		sign func(g *Gate) error
		want error
	}{
		{"a certificate, through Sign", func(g *Gate) error { return g.SignCert(newUserCert(testSigner(t).PublicKey())) }, nil},
		{"an SSHSIG, through SignMessage", func(g *Gate) error {
			msg := []byte("a message")
			if err := g.Register(testNamespace, msg); err != nil {
				t.Fatal(err)
			}
			_, err := sshsig.Sign(g, testNamespace, msg)
			return err
		}, nil},
		{"host certificates, through SignHostCerts", func(g *Gate) error {
			_, err := g.SignHostCerts([]*ssh.Certificate{newHostCert(t, "a")}, request)
			return err
		}, signer.ErrHelperAhead},
	} {
		t.Run(row.name, func(t *testing.T) {
			state := t.TempDir()
			t.Setenv(signertest.StateEnv, state)
			if err := signertest.HoldBaseline(state, policy); err != nil {
				t.Fatal(err)
			}
			g, logPath := helperGate(t, "", Baseline{Published: true})
			g.WithFollow(signer.Chain{})
			if err := row.sign(g); !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			asked, err := signertest.Signing(logPath)
			if err != nil || (row.want != nil) != (len(asked) == 0) {
				t.Errorf("the helper was asked to sign with %q (%v), and the follow stopped it: %v", asked, err, row.want != nil)
			}
		})
	}
}
