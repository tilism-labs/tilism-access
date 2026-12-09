package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestTheReadKeySignsInItsFourNamespacesAndNoOther(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	dir, store := t.TempDir(), secretstoretest.New(t, "fake-store")
	writeFile(t, filepath.Join(dir, SealedReadKeyFile), string(sealedKeyFile(t, store, key)))
	k, err := Admin{Stores: store, Now: time.Now}.OpenReadKey(t.Context(), dir, State{ReadKey: keyLine(pub), ReadKeyStore: store.Name()})
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("a message")
	tests := []struct {
		namespace string
		signs     bool
	}{
		{readauth.Namespace, true},
		{readauth.CallNamespace, true},
		{bundle.NamespaceRevokeAgent, true},
		{agentdoc.NamespaceDeviceInvite, true},
		{policydoc.Namespace, false},
	}
	for _, tc := range tests {
		t.Run(tc.namespace, func(t *testing.T) {
			armored, err := sshsig.Sign(k.signer, tc.namespace, msg)
			if tc.signs {
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if _, err := sshsig.Verify([]ssh.PublicKey{pub}, tc.namespace, msg, armored); err != nil {
					t.Errorf("the signature does not verify: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrReadNamespace) {
				t.Errorf("Sign = %v, want %v", err, ErrReadNamespace)
			}
		})
	}
	if _, err := k.signer.Sign(rand.Reader, []byte("bytes that are no preimage")); !errors.Is(err, ErrReadNamespace) {
		t.Errorf("signing bytes that are no preimage = %v, want %v", err, ErrReadNamespace)
	}
}

func TestOpenReadKeyOpensOnlyThroughTheRecordedStore(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		recorded string
		wantText string
	}{
		{"state.json records systemd-creds, and only Detect's store works", "systemd-creds", "through systemd-creds"},
		{"a recorded read key with no store", "", "no store that sealed it"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, detected := t.TempDir(), secretstoretest.New(t, "secret-service")
			detected.Others = map[string]secretstore.Store{"systemd-creds": secretstoretest.New(t, "systemd-creds")}
			writeFile(t, filepath.Join(dir, SealedReadKeyFile), string(sealedKeyFile(t, detected, key)))
			_, err := Admin{Stores: detected, Now: time.Now}.OpenReadKey(t.Context(), dir, State{ReadKey: keyLine(pub), ReadKeyStore: tc.recorded})
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("OpenReadKey = %v, want an error saying %q", err, tc.wantText)
			}
		})
	}
}
