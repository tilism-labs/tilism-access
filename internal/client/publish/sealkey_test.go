package publish

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func sealKeyFingerprint(t *testing.T, sealKey string) string {
	t.Helper()
	k, err := names.SealKey(sealKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(k.Bytes())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var sharedMacKey = sync.OnceValues(newMacKeyFile)

func newMacKeyFile() (keyFile, error) {
	dir, err := os.MkdirTemp("", "publish-mac-")
	if err != nil {
		return keyFile{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	block, err := ssh.MarshalPrivateKey(signertest.PrivateKey(), "")
	if err != nil {
		return keyFile{}, err
	}
	path := filepath.Join(dir, "mac")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return keyFile{}, err
	}
	cmd := exec.CommandContext(context.Background(), "ssh-keygen", "-q", "-p", "-a", sharedRounds, "-P", "", "-N", backupPassphrase, "-f", path) //nolint:gosec // G204: the ssh-keygen of the build image, with the test's own arguments
	if out, err := cmd.CombinedOutput(); err != nil {
		return keyFile{}, fmt.Errorf("ssh-keygen: %w: %s", err, out)
	}
	k := keyFile{pub: signertest.PublicKey(), pubFile: ssh.MarshalAuthorizedKey(signertest.PublicKey())}
	if k.file, err = os.ReadFile(path); err != nil { //nolint:gosec // G304: the file ssh-keygen just wrote in a directory of this process's own
		return keyFile{}, err
	}
	return k, writeAnswer(k.pub, backupPassphrase)
}

func signWithKeyFile(t *testing.T, w *world) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mac")
	copyKeyFile(t, path, sharedMacKey)
	w.setState(t, func(s *keys.State) {
		i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "mac" })
		s.Keys[i].Signer = signer.Config{Kind: signer.KindFile, Path: path}
	})
}

func TestAGainedSealKeyLandsInTheHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		kept bool
	}{
		{"a publish that signs the pair and sends it", false},
		{"a publish that sends the pair that an earlier one kept", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			signWithKeyFile(t, w)
			w.co.downPublish.Store(tc.kept)
			err := w.publish(t)
			if tc.kept {
				if err == nil {
					t.Fatal("the publish succeeded against a coordinator that refuses to take a policy")
				}
				w.co.downPublish.Store(false)
				w.admin.In = strings.NewReader("y\n")
				err = w.publish(t)
			}
			if err != nil {
				t.Fatalf("publish = %v, want the seal-only pair sent", err)
			}
			s := w.state(t)
			var published string
			for _, r := range w.headDoc(t).ReadKeys.All() {
				if names.SameKey(r.Key, s.ReadKey) {
					published = r.SealKey
				}
			}
			if s.SealKey == "" || s.Head.Version != 2 || published != s.SealKey {
				t.Errorf("the state records the seal key %q at version %d, and the head gives this device's read key %q; want version 2, whose read key has the state's seal key", s.SealKey, s.Head.Version, published)
			}
		})
	}
}

func TestOnlyAPublishWithNoOtherChangeAddsTheDevicesSealKey(t *testing.T) {
	t.Parallel()
	terminal := withKeyOf(signer.KindFile)
	published := func(t *testing.T) *world { return publishedWorld(t) }
	tests := []struct {
		name    string
		world   func(t *testing.T) *world
		prepare func(t *testing.T, w *world)
		gains   bool
		says    string
		wantErr string
	}{
		{name: "a terminal device with policy.yaml as published", world: published, prepare: terminal, gains: true,
			says: "1 of these changes widen access.", wantErr: "not confirmed"},
		{name: "a terminal device with another change in policy.yaml", world: published, says: "Signing this policy, which is version 2", wantErr: "not confirmed",
			prepare: func(t *testing.T, w *world) { terminal(t, w); w.writePolicy(t, changedFile) }},
		{name: "a --signer-cmd device", world: published, says: "Nothing to publish"},
		{name: "a terminal device whose signed change waits", world: failedLaterWorld, prepare: terminal,
			wantErr: "the key file of mac can't be read"},
		{name: "a head whose admin threshold is 2", world: thresholdTwoWorld, prepare: terminal,
			says: "that change needs 2 of your admin keys, in a publish of its own that they sign, which waits on co-signing (access#801)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			w.out.Reset()
			w.admin.In = strings.NewReader("n\n")
			if err := w.publish(t); (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("publish = %v, want an error that says %q", err, tc.wantErr)
			}
			s := w.state(t)
			_, statErr := os.Lstat(filepath.Join(w.paths.Owner, keys.SealedSealKeyFile))
			if !strings.Contains(w.out.String(), tc.says) {
				t.Errorf("the owner was shown %q, want it to say %q", w.out.String(), tc.says)
			}
			if !tc.gains {
				if s.SealKey != "" || !errors.Is(statErr, fs.ErrNotExist) || strings.Contains(w.out.String(), "seal key SHA256:") {
					t.Errorf("the state records the seal key %q, the sealed file is there (%v), and the owner was shown %q; want no seal key, no file and none shown", s.SealKey, statErr, w.out.String())
				}
				return
			}
			if s.SealKey == "" || statErr != nil {
				t.Fatalf("the state records the seal key %q and the sealed file is there (%v), want both", s.SealKey, statErr)
			}
			if want := `the read key of "phone" (`; !strings.Contains(w.out.String(), want) || !strings.Contains(w.out.String(), "seal key "+sealKeyFingerprint(t, s.SealKey)+")   (widens access)") {
				t.Errorf("the change shown was %q, want the read key line %q that ends with this device's seal key, marked as widening access", w.out.String(), want)
			}
		})
	}
}
