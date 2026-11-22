package enroltest

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
)

// NewOwnerLogin leaves in the owner state directory what `tilism login` leaves, so that the ssh config of [sshconfig.Write]
// logs in with it, and returns the CA's public key. state must be short enough for a unix socket's path.
func NewOwnerLogin(t *testing.T, state, principal string) ssh.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	loginKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	ca := NewSigner(t)
	cert := &ssh.Certificate{Key: loginKey, CertType: ssh.UserCert, ValidPrincipals: []string{principal}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, filepath.Dir(localstate.LoginPubFile)), 0o700); err != nil {
		t.Fatal(err)
	}
	Write(t, filepath.Join(state, localstate.LoginPubFile), Line(loginKey)+"\n")
	Write(t, filepath.Join(state, localstate.LoginCertFile), Line(cert)+"\n")
	sock, err := readagent.LoginSocketPath(state)
	if err != nil {
		t.Fatal(err)
	}
	keystest.ServeKey(t, sock, priv)
	return ca.PublicKey()
}
