package gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const testTenant = "0b1f4c9e-7a3d-4e52-9c86-3d2a1f0e5b74"

func policyWithHosts(t *testing.T, hosts ...string) (policy, keyList []byte) {
	t.Helper()
	raw, _ := policyAt(t, 2)
	draft, err := policydoc.ParseDraft(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := draft.DraftDoc()
	entries := make([]policydoc.Entry[policydoc.Host], len(hosts))
	for i, h := range hosts {
		entries[i] = policydoc.Entry[policydoc.Host]{Name: h}
	}
	if d.Hosts, err = policydoc.NewEntries(entries...); err != nil {
		t.Fatal(err)
	}
	if policy, err = policydoc.Encode(&d); err != nil {
		t.Fatal(err)
	}
	if keyList, err = policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(policy))); err != nil {
		t.Fatal(err)
	}
	return policy, keyList
}

func hostKeyDoc(t *testing.T, host string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := hostcert.NewKeyDoc(testTenant, host, k, time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestSignPublishOverAHelper(t *testing.T) {
	policy, keyList := policyWithHosts(t, "s1")
	hostKey := hostKeyDoc(t, "s1")
	published := Baseline{Published: true}
	tests := []struct {
		name     string
		baseline Baseline
		fault    string
		hostKeys [][]byte
		want     error
		asked    []string
	}{
		{"a published policy signs the pair in 1 request", published, "", nil, nil, []string{"sign-publish"}},
		{"a host key document is signed in the same request", published, "", [][]byte{hostKey}, nil, []string{"sign-publish"}},
		{"a helper that declines the extras signs no host key document", published, signertest.FaultDeclineExtras, [][]byte{hostKey}, signer.ErrExtrasDeclined, []string{"sign-publish", "sign-publish"}},
		{"a helper with no batch signs the host key document on its own", published, signertest.FaultNoBatch, [][]byte{hostKey}, nil, []string{"sign-publish", "sign", "sign", "sign"}},
		{"a new account's baseline never reaches the helper", Baseline{NewAccount: true}, "", nil, ErrNoBaseline, nil},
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
			signed, err := g.SignPublish(Publish{Policy: policy, KeyList: keyList, HostKeys: tc.hostKeys})
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignPublish = %v, want %v", err, tc.want)
			}
			if err == nil || errors.Is(err, signer.ErrExtrasDeclined) {
				type signedDoc struct {
					namespace string
					msg, sig  []byte
				}
				docs := []signedDoc{{policydoc.Namespace, policy, signed.Policy}, {policydoc.KeyListNamespace, keyList, signed.KeyList}}
				if err == nil && len(tc.hostKeys) > 0 {
					if len(signed.HostKeys) != 1 {
						t.Fatalf("%d host key signatures for 1 host key document", len(signed.HostKeys))
					}
					docs = append(docs, signedDoc{hostreport.NamespaceHostKey, hostKey, signed.HostKeys[0]})
				}
				for _, d := range docs {
					if _, err := sshsig.Verify([]ssh.PublicKey{g.PublicKey()}, d.namespace, d.msg, d.sig); err != nil {
						t.Errorf("the signature in %s does not verify: %v", d.namespace, err)
					}
				}
			}
			if err != nil && len(signed.HostKeys) != 0 {
				t.Errorf("%d host key signatures came back with %v", len(signed.HostKeys), err)
			}
			if got, err := signertest.Signing(logPath); err != nil || !slices.Equal(got, tc.asked) {
				t.Errorf("the helper was asked %v, %v, want %v", got, err, tc.asked)
			}
		})
	}
}
