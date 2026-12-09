package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestReadAgentRefusesToSignAPolicyDocument(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	keyIn, keyOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyOut.Write(pem.EncodeToMemory(block)); err != nil {
		t.Fatal(err)
	}
	_ = keyOut.Close()
	t.Cleanup(func() { _ = keyIn.Close() })

	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup
	serving.Go(func() {
		if err := ServeReadKey(t.Context(), keyIn, l, sock); err != nil {
			t.Errorf("ServeReadKey: %v", err)
		}
	})
	t.Cleanup(serving.Wait)

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	signers, err := agent.NewClient(conn).Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("Signers = %d, %v, want the holder's 1 key", len(signers), err)
	}
	for _, tc := range []struct {
		namespace string
		signs     bool
	}{
		{readauth.Namespace, true},
		{policydoc.Namespace, false},
	} {
		t.Run(tc.namespace, func(t *testing.T) {
			armored, err := sshsig.Sign(signers[0], tc.namespace, []byte("a message"))
			if tc.signs {
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if _, err := sshsig.Verify([]ssh.PublicKey{pub}, tc.namespace, []byte("a message"), armored); err != nil {
					t.Errorf("the signature does not verify: %v", err)
				}
			} else if err == nil {
				t.Error("the holder signed in a namespace that the read key must not sign in")
			}
		})
	}
}
