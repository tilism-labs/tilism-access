package sshsig

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestInteropWithSSHKeygen(t *testing.T) {
	msg := []byte("interop payload")
	dual := newTestVerifier(t)
	for _, kk := range keyKinds {
		t.Run(kk.name+"/signed here, checked by ssh-keygen", func(t *testing.T) {
			s := kk.generate(t)
			sig := mustSign(t, s, msg)
			if err := opensshVerify(t, s.PublicKey(), testNamespace, msg, sig); err != nil {
				t.Errorf("ssh-keygen refused a signature made here: %v", err)
			}
			if _, err := dual.Verify(t.Context(), []ssh.PublicKey{s.PublicKey()}, testNamespace, msg, sig); err != nil {
				t.Errorf("OpenSSHVerifier refused a signature that both verifiers accept: %v", err)
			}
		})
		for _, hashAlg := range []string{"sha512", "sha256"} {
			t.Run(kk.name+"/signed by ssh-keygen with "+hashAlg+", checked here", func(t *testing.T) {
				key := filepath.Join(t.TempDir(), "key")
				if out, err := runOpenSSH(t, nil, append([]string{"-q", "-N", "", "-f", key}, kk.keygenArgs...)...); err != nil {
					t.Fatalf("ssh-keygen: %v\n%s", err, out)
				}
				pubLine, err := os.ReadFile(key + ".pub") //nolint:gosec // G304: a path inside t.TempDir()
				if err != nil {
					t.Fatal(err)
				}
				keys, err := ParseKeys([]string{string(pubLine)})
				if err != nil {
					t.Fatal(err)
				}
				sig, err := runOpenSSH(t, msg, "-Y", "sign", "-f", key, "-n", testNamespace, "-O", "hashalg="+hashAlg)
				if err != nil {
					t.Fatal(err)
				}
				// The signing key is second in the list, so a verifier that took the first key would return the wrong one.
				got, err := dual.Verify(t.Context(), []ssh.PublicKey{kk.generate(t).PublicKey(), keys[0]}, testNamespace, msg, sig)
				if err != nil {
					t.Fatalf("a signature made by ssh-keygen was refused: %v", err)
				}
				if !bytes.Equal(got.Key().Marshal(), keys[0].Marshal()) {
					t.Error("Verify returned a key other than the one that signed")
				}
			})
		}
	}
	for _, typ := range skTypes {
		t.Run(typ+"/signed here, checked by ssh-keygen", func(t *testing.T) {
			s := newSKSigner(t, typ, 0x01)
			sig := mustSign(t, s, msg)
			if err := opensshVerify(t, s.PublicKey(), testNamespace, msg, sig); err != nil {
				t.Errorf("ssh-keygen refused a FIDO signature made here: %v", err)
			}
			if _, err := dual.Verify(t.Context(), []ssh.PublicKey{s.PublicKey()}, testNamespace, msg, sig); err != nil {
				t.Errorf("OpenSSHVerifier refused a FIDO signature that both verifiers accept: %v", err)
			}
		})
	}
}
