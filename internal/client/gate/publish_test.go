package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const helperEnv = "TILISM_GATE_TEST_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(signertest.Serve(args, os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func TestSignFirstPublishOverAHelper(t *testing.T) {
	policy, keyList := policyAt(t, 1)
	newAccount := Baseline{NewAccount: true}
	tests := []struct {
		name     string
		fault    string
		baseline Baseline
		want     error
		asked    []string
	}{
		{"1 request signs the pair", "", newAccount, nil, []string{"sign-first-publish"}},
		{"a helper with no batch signs each document", signertest.FaultNoBatch, newAccount, nil, []string{"sign-first-publish", "sign", "sign"}},
		{"a declined pair is signed by nobody", signertest.FaultDecline, newAccount, signer.ErrDeclined, []string{"sign-first-publish"}},
		{"no baseline never reaches the helper", "", Baseline{}, ErrNoBaseline, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "calls")
			t.Setenv(helperEnv, "1")
			t.Setenv("GORACE", "atexit_sleep_ms=0")
			t.Setenv(signertest.FaultEnv, tc.fault)
			t.Setenv(signertest.LogEnv, logPath)
			s, err := signer.Load(context.Background(), signer.Config{Kind: signer.KindExec, Cmd: []string{os.Args[0], "--"}, Pub: signertest.Pub()})
			if err != nil {
				t.Fatal(err)
			}
			g := New(s).WithBaseline(tc.baseline)
			policySig, keyListSig, err := g.SignFirstPublish(policy, keyList)
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignFirstPublish = %v, want %v", err, tc.want)
			}
			if err == nil {
				for _, d := range []struct {
					namespace string
					msg, sig  []byte
				}{{policydoc.Namespace, policy, policySig}, {policydoc.KeyListNamespace, keyList, keyListSig}} {
					if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, d.namespace, d.msg, d.sig); err != nil {
						t.Errorf("the signature in %s does not verify: %v", d.namespace, err)
					}
				}
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
		})
	}
}
