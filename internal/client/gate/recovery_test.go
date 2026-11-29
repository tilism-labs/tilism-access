package gate

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func recoveryRequest(t *testing.T) (policy, keyList []byte, sigs [][]byte) {
	t.Helper()
	line := func(pub ed25519.PublicKey) string {
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	}
	laptop, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recoveryPub, recoveryPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := policydoc.Doc{
		Tenant: testTenant, Version: 2, Expires: 2_000_000_000, AdminThreshold: 1, Previous: policydoc.Hash([]byte("an earlier policy")),
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: line(laptop), Label: "laptop", Kind: "software"},
			policydoc.AdminKey{Key: line(recoveryPub), Label: "recovery", Kind: policydoc.KindRecovery}),
	}
	if policy, err = policydoc.Encode(&d); err != nil {
		t.Fatal(err)
	}
	if keyList, err = policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(policy))); err != nil {
		t.Fatal(err)
	}
	recoverySigner, err := ssh.NewSignerFromKey(recoveryPriv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(recoverySigner, policydoc.Namespace, policy)
	if err != nil {
		t.Fatal(err)
	}
	return policy, keyList, [][]byte{sig}
}

func TestTheGateSignsARecoveryPairOnlyAsItsCallerSays(t *testing.T) {
	signertest.NeedVerifier(t)
	for _, row := range []struct {
		name         string
		fault        string
		keepsState   bool
		eachAlone    bool
		noConfirm    bool
		wrongKeyList bool
		want         error
		text         string
		asked        []string
	}{
		{name: "the batch", keepsState: true, asked: []string{"sign-recovery-publish"}},
		{name: "unknown command to the batch", fault: signertest.FaultNoBatch, keepsState: true, want: ErrNoRecoveryCall, asked: []string{"sign-recovery-publish"}},
		{name: "each alone", eachAlone: true, asked: []string{"sign", "sign"}},
		{name: "each alone to a helper that implements follow", keepsState: true, eachAlone: true, want: ErrEachAloneRefused, text: "implements follow"},
		{name: "each alone to a helper whose answer to follow is garbage", fault: signertest.FaultFollowGarbage, keepsState: true, eachAlone: true, want: ErrEachAloneRefused, text: "answer to follow"},
		{name: "each alone with no question for the owner", eachAlone: true, noConfirm: true, want: ErrEachAloneRefused, text: "no question to ask"},
		{name: "each alone with a key list that is not the policy's", eachAlone: true, wrongKeyList: true, want: signer.ErrShape},
	} {
		t.Run(row.name, func(t *testing.T) {
			policy, keyList, sigs := recoveryRequest(t)
			if row.wrongKeyList {
				keyList = []byte("not the key list of the policy")
			}
			if row.keepsState {
				t.Setenv(signertest.StateEnv, t.TempDir())
			}
			g, logPath := helperGate(t, row.fault, Baseline{Published: true})
			if !row.noConfirm {
				g.WithConfirm(func() error { return nil })
			}
			var signed Signed
			var err error
			if row.eachAlone {
				signed, err = g.SignRecoveryEachAlone(policy, keyList)
			} else {
				signed, err = g.SignRecoveryPublish(policy, keyList, sigs)
			}
			if !errors.Is(err, row.want) || (err != nil && !strings.Contains(err.Error(), row.text)) {
				t.Fatalf("got %v, want %v and the text %q", err, row.want, row.text)
			}
			if errors.Is(err, signer.ErrBatchUnsupported) {
				t.Errorf("the error %v is signer.ErrBatchUnsupported, which signs each document on its own", err)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, row.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, row.asked)
			}
			if row.want != nil {
				return
			}
			for _, d := range []struct {
				namespace string
				msg, sig  []byte
			}{{policydoc.Namespace, policy, signed.Policy}, {policydoc.KeyListNamespace, keyList, signed.KeyList}} {
				if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, d.namespace, d.msg, d.sig); err != nil {
					t.Errorf("the signature in %s does not verify under the gate's key: %v", d.namespace, err)
				}
			}
		})
	}
}
