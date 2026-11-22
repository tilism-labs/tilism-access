package agentdir

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/keys/keystest"
	"github.com/tilism-labs/tilism-access/internal/client/readagent"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// holderRig is an agent directory with a key, over a short path, because a unix socket's path is limited and t.TempDir()
// names its directory after the test.
type holderRig struct {
	rig
	sock    string
	pub     ssh.PublicKey
	started int
}

func newHolderRig(t *testing.T) *holderRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "h") //nolint:usetesting // t.TempDir() names the directory after the test, which can pass the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	store := secretstoretest.New(t, "fake-store")
	r := &holderRig{rig: rig{dir: dir, store: store, admin: keys.Admin{Stores: store, Now: time.Now, Getenv: func(string) string { return "" }}}}
	if r.sock, err = readagent.LoginSocketPath(dir); err != nil {
		t.Fatal(err)
	}
	r.admin.StartLoginAgent = keystest.ServeLoginHolder(t, &r.started)
	k, err := Ensure(t.Context(), r.admin, dir)
	if err != nil {
		t.Fatal(err)
	}
	r.pub = k.PublicKey()
	return r
}

func fp(k ssh.PublicKey) string {
	if k == nil {
		return "no key"
	}
	return ssh.FingerprintSHA256(k)
}

func (r *holderRig) startOther(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, pub := freshKey(t)
	if err := r.admin.StartLoginAgent(t.Context(), r.sock, pub, privatePEM(t, priv)); err != nil {
		t.Fatal(err)
	}
	return pub
}

func (r *holderRig) heldNow(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, err := readagent.Holds(t.Context(), r.sock)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// noPlainPrivateKey fails for every regular file under the agent directory that a private key parser accepts: the
// agent's key is sealed or in the holder's memory, never in a plain file.
func (r *holderRig) noPlainPrivateKey(t *testing.T) {
	t.Helper()
	err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		f, err := os.Open(path) //nolint:gosec // G304: a file of the test's own temporary directory
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if _, err := ssh.ParseRawPrivateKey(raw); err == nil {
			t.Errorf("%s holds a private key that no store sealed", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHoldLoginKeyRetiresAHolderOfAnotherKey(t *testing.T) {
	tests := []struct {
		name     string
		before   func(t *testing.T, r *holderRig) (agents bool)
		unlisted bool
	}{
		{name: "no holder", before: func(*testing.T, *holderRig) bool { return false }},
		{name: "the holder of the agent key", before: func(t *testing.T, r *holderRig) bool {
			if _, err := HoldLoginKey(t.Context(), r.admin, r.dir, true); err != nil {
				t.Fatal(err)
			}
			return true
		}},
		{name: "the holder of another key", before: func(t *testing.T, r *holderRig) bool {
			r.startOther(t)
			return false
		}},
		{name: "a holder of 2 keys", before: func(t *testing.T, r *holderRig) bool {
			keystest.ServeKeyring(t, r.sock, 2)
			return false
		}},
		{name: "a holder that never answers", unlisted: true, before: func(t *testing.T, r *holderRig) bool {
			keystest.ServeSilentHolder(t, r.sock)
			return false
		}},
	}
	for _, tc := range tests {
		for _, start := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: ", no start", true: ", start"}[start], func(t *testing.T) {
				r := newHolderRig(t)
				agents := tc.before(t, r)
				socketBefore, _ := os.Lstat(r.sock)
				opensBefore, startedBefore := r.store.Opens(), r.started

				got, err := HoldLoginKey(t.Context(), r.admin, r.dir, start)

				opens, started := r.store.Opens()-opensBefore, r.started-startedBefore
				switch {
				case agents:
					if err != nil || !sameKey(got, r.pub) || opens != 0 || started != 0 {
						t.Errorf("HoldLoginKey = %s, %v with %d opens and %d starts, want the agent key at once, with none", fp(got), err, opens, started)
					}
				case !start:
					if err == nil || errors.Is(err, keys.ErrAgentKeyNotHeld) == tc.unlisted || opens != 0 || started != 0 {
						t.Errorf("HoldLoginKey = %v with %d opens and %d starts, want ErrAgentKeyNotHeld (the listing's own error for a holder that can't be listed) and none", err, opens, started)
					}
					if now, _ := os.Lstat(r.sock); (socketBefore == nil) != (now == nil) || (now != nil && !os.SameFile(now, socketBefore)) {
						t.Error("a call that may not start changed the socket of the holder")
					}
				default:
					if err != nil || !sameKey(got, r.pub) || opens != 1 || started != 1 {
						t.Errorf("HoldLoginKey = %s, %v with %d opens and %d starts, want the agent key, 1 open and 1 start", fp(got), err, opens, started)
					}
					if !sameKey(r.heldNow(t), r.pub) {
						t.Error("the holder at the socket is not the agent's")
					}
				}
				if agents || start {
					again, err := HoldLoginKey(t.Context(), r.admin, r.dir, false)
					if err != nil || !sameKey(again, r.pub) || r.store.Opens()-opensBefore != opens {
						t.Errorf("a second call = %s, %v, want the agent key held, with no more opens", fp(again), err)
					}
				}
				r.noPlainPrivateKey(t)
			})
		}
	}
}

func TestHoldLoginKeyAsksForThePassphraseOnceForTheStart(t *testing.T) {
	r := newHolderRig(t)
	removeKey(t, r)
	r.store.DetectErr = secretstore.ErrNoStore
	var prompts []string
	r.admin.Terminal, r.admin.Err = true, io.Discard
	r.admin.Passphrase = func(prompt string) ([]byte, error) {
		prompts = append(prompts, prompt)
		return []byte("correct horse"), nil
	}
	k, err := Ensure(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	r.pub, prompts = k.PublicKey(), nil

	if _, err := HoldLoginKey(t.Context(), r.admin, r.dir, false); !errors.Is(err, keys.ErrAgentKeyNotHeld) || len(prompts) != 0 {
		t.Fatalf("with no start: %v after %d prompts, want ErrAgentKeyNotHeld after none", err, len(prompts))
	}
	for i := 0; i < 2; i++ {
		got, err := HoldLoginKey(t.Context(), r.admin, r.dir, true)
		if err != nil || !sameKey(got, r.pub) || len(prompts) != 1 {
			t.Fatalf("start %d: %s, %v after %d prompts, want the agent key after 1 prompt in all", i+1, fp(got), err, len(prompts))
		}
	}
}

func TestHoldLoginKeyRefusesADirectoryThatHoldsNoUsableKey(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, r *holderRig)
		wantIs  error
		wantErr string
	}{
		{"no key and no record", func(t *testing.T, r *holderRig) { removeKey(t, r) }, ErrNotSetUp, ""},
		{"a record of a key whose file is gone", func(t *testing.T, r *holderRig) {
			if err := os.Remove(r.path(SealedKeyFile)); err != nil {
				t.Fatal(err)
			}
		}, nil, "is gone"},
		{"a key file that the record has no key for", func(t *testing.T, r *holderRig) {
			r.save(t, Record{KeyStore: r.store.Name()})
		}, nil, "the key that agent.json records"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newHolderRig(t)
			tc.setup(t, r)
			before := dirEntries(t, r.dir)

			got, err := HoldLoginKey(t.Context(), r.admin, r.dir, true)

			if err == nil || (tc.wantIs != nil && !errors.Is(err, tc.wantIs)) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("HoldLoginKey = %s, %v, want a refusal saying %q", fp(got), err, tc.wantErr)
			}
			if after := dirEntries(t, r.dir); !slices.Equal(before, after) {
				t.Errorf("the refusal changed the directory: %v, was %v", after, before)
			}
			if r.started != 0 {
				t.Errorf("the refusal started %d holders", r.started)
			}
		})
	}
}

func removeKey(t *testing.T, r *holderRig) {
	t.Helper()
	for _, name := range []string{SealedKeyFile, RecordFile} {
		if err := os.Remove(r.path(name)); err != nil {
			t.Fatal(err)
		}
	}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // G115: a test's own small field
	return append(b, s...)
}

func loginRequest(session string, pub ssh.PublicKey) []byte {
	b := sshString(nil, []byte(session))
	b = append(b, 50)
	b = sshString(b, []byte("agent"))
	b = sshString(b, []byte("ssh-connection"))
	b = sshString(b, []byte("publickey"))
	b = append(b, 1)
	b = sshString(b, []byte(pub.Type()))
	return sshString(b, pub.Marshal())
}

func TestTheAgentsHolderRefusesEveryAgentNamespace(t *testing.T) {
	r := newHolderRig(t)
	if _, err := HoldLoginKey(t.Context(), r.admin, r.dir, true); err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	a := agent.NewClient(conn)
	bind := ssh.Marshal(struct {
		HostKey, SessionID, Signature []byte
		Forwarding                    bool
	}{[]byte("host key"), []byte("session"), []byte("signature"), false})
	if _, err := a.Extension("session-bind@openssh.com", bind); err != nil {
		t.Fatalf("bind: %v", err)
	}

	for _, ns := range []string{readauth.Namespace, readauth.CallNamespace, agentdoc.NamespaceJoin, agentdoc.NamespaceRequest, agentdoc.NamespaceAsk} {
		if _, err := a.Sign(r.pub, sshsig.Preimage(ns, []byte("a message"))); err == nil {
			t.Errorf("the holder signed in the namespace %s", ns)
		}
	}
	login := loginRequest("session", r.pub)
	sig, err := a.Sign(r.pub, login)
	if err != nil {
		t.Fatalf("the holder refused a bound ssh login: %v", err)
	}
	if err := r.pub.Verify(login, sig); err != nil {
		t.Errorf("the login signature does not verify: %v", err)
	}
}
