package agentdir

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

type rig struct {
	dir   string
	store *secretstoretest.Fake
	admin keys.Admin
}

func newRig(t *testing.T) rig {
	t.Helper()
	store := secretstoretest.New(t, "fake-store")
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return rig{dir: dir, store: store, admin: keys.Admin{Stores: store, Now: time.Now, Getenv: func(string) string { return "" }}}
}

func (r rig) path(name string) string { return filepath.Join(r.dir, name) }

func (r rig) save(t *testing.T, rec Record) {
	t.Helper()
	if err := Save(r.dir, rec); err != nil {
		t.Fatal(err)
	}
}

func (r rig) load(t *testing.T) Record {
	t.Helper()
	rec, err := Load(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func freshKey(t *testing.T) (ed25519.PrivateKey, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func privatePEM(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func plantKey(t *testing.T, path string, store *secretstoretest.Fake) ssh.PublicKey {
	t.Helper()
	priv, pub := freshKey(t)
	sealed, err := store.Seal(t.Context(), privatePEM(t, priv))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	return pub
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

func TestTheAgentKeyIsNeverAPlainFile(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, r rig)
		want  func(err error) bool
	}{
		{"a plain OpenSSH key at the key file is refused unread", func(t *testing.T, r rig) {
			priv, _ := freshKey(t)
			if err := os.WriteFile(r.path(SealedKeyFile), privatePEM(t, priv), 0o600); err != nil {
				t.Fatal(err)
			}
			r.save(t, Record{KeyStore: r.store.Name()})
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "plain key") }},
		{"no store and no way to ask for a passphrase makes nothing", func(t *testing.T, r rig) {
			r.store.DetectErr = secretstore.ErrNoStore
		}, func(err error) bool { return errors.Is(err, keys.ErrNoAgentKeyAsk) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			tc.setup(t, r)
			before, err := os.ReadDir(r.dir)
			if err != nil {
				t.Fatal(err)
			}
			k, err := Ensure(t.Context(), r.admin, r.dir)
			if k != nil || !tc.want(err) {
				t.Errorf("Ensure = %v, %v, want a refusal", k, err)
			}
			if r.store.Opens() != 0 {
				t.Errorf("the store was asked to open a key %d times, want 0", r.store.Opens())
			}
			if after, err := os.ReadDir(r.dir); err != nil || len(after) != len(before) {
				t.Errorf("the directory went from %d entries to %d, %v, want it unchanged", len(before), len(after), err)
			}
		})
	}
}

func TestTheAgentKeyOpensOnlyThroughTheStoreThatSealedIt(t *testing.T) {
	r := newRig(t)
	other := secretstoretest.New(t, "other-store")
	r.store.Others = map[string]secretstore.Store{other.Name(): other}
	want := plantKey(t, r.path(SealedKeyFile), other)
	r.save(t, Record{KeyStore: other.Name()})
	k, err := Open(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !sameKey(k.PublicKey(), want) || r.store.Opens() != 0 || other.Opens() != 1 {
		t.Errorf("the key opened as %s with Detect's store opening %d times and the recorded store %d, want the sealed key, 0 and 1",
			ssh.FingerprintSHA256(k.PublicKey()), r.store.Opens(), other.Opens())
	}

	r = newRig(t)
	plantKey(t, r.path(SealedKeyFile), r.store)
	r.save(t, Record{KeyStore: "no-such-store"})
	if k, err := Open(t.Context(), r.admin, r.dir); k != nil || err == nil || r.store.Opens() != 0 {
		t.Errorf("Open with an unknown recorded store = %v, %v after %d opens, want a refusal and no open", k, err, r.store.Opens())
	}
}

func TestTheAgentDirectoryMakesItsKeyOnce(t *testing.T) {
	ctx := t.Context()
	t.Run("a second run opens the key that the first made, from the record that it wrote", func(t *testing.T) {
		r := newRig(t)
		first, err := Ensure(ctx, r.admin, r.dir)
		if err != nil {
			t.Fatal(err)
		}
		made := readBytes(t, r.path(SealedKeyFile))
		second, err := Ensure(ctx, r.admin, r.dir)
		if err != nil {
			t.Fatal(err)
		}
		if rec := r.load(t); !sameKey(first.PublicKey(), second.PublicKey()) || rec.KeyStore != r.store.Name() || rec.Key != keyLine(first.PublicKey()) {
			t.Errorf("the second run holds %s, and the record is %+v, want the first key under the store that sealed it",
				ssh.FingerprintSHA256(second.PublicKey()), rec)
		}
		if !bytes.Equal(made, readBytes(t, r.path(SealedKeyFile))) {
			t.Error("the second run rewrote the key file")
		}
	})
	t.Run("a stop after the store's line makes the key under that store", func(t *testing.T) {
		r := newRig(t)
		r.save(t, Record{KeyStore: r.store.Name()})
		k, err := Ensure(ctx, r.admin, r.dir)
		if err != nil {
			t.Fatal(err)
		}
		if rec := r.load(t); rec.Key != keyLine(k.PublicKey()) {
			t.Errorf("the record holds %q, want the new key's line", rec.Key)
		}
	})
	t.Run("a stop after the key file records the file's key", func(t *testing.T) {
		r := newRig(t)
		want := plantKey(t, r.path(SealedKeyFile), r.store)
		r.save(t, Record{KeyStore: r.store.Name()})
		k, err := Ensure(ctx, r.admin, r.dir)
		if err != nil {
			t.Fatal(err)
		}
		if rec := r.load(t); !sameKey(k.PublicKey(), want) || rec.Key != keyLine(want) {
			t.Errorf("the key is %s and the record %q, want the file's key and its line", ssh.FingerprintSHA256(k.PublicKey()), rec.Key)
		}
	})
	refusals := []struct {
		name  string
		setup func(t *testing.T, r rig) Record
	}{
		{"a record whose key differs from the file's is refused and the file is kept", func(t *testing.T, r rig) Record {
			plantKey(t, r.path(SealedKeyFile), r.store)
			_, other := freshKey(t)
			return Record{KeyStore: r.store.Name(), Key: keyLine(other)}
		}},
		{"a record of a key whose file is gone is refused and no key is made", func(t *testing.T, r rig) Record {
			_, other := freshKey(t)
			return Record{KeyStore: r.store.Name(), Key: keyLine(other)}
		}},
		{"a key file with no record of its store is refused and kept", func(t *testing.T, r rig) Record {
			plantKey(t, r.path(SealedKeyFile), r.store)
			return Record{}
		}},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			rec := tc.setup(t, r)
			if rec != (Record{}) {
				r.save(t, rec)
			}
			files := map[string][]byte{}
			for _, name := range []string{SealedKeyFile, RecordFile} {
				if raw, err := os.ReadFile(r.path(name)); err == nil {
					files[name] = raw
				}
			}
			if k, err := Ensure(ctx, r.admin, r.dir); k != nil || err == nil {
				t.Fatalf("Ensure = %v, %v, want a refusal", k, err)
			}
			entries, err := os.ReadDir(r.dir)
			if err != nil || len(entries) != len(files) {
				t.Errorf("the directory holds %d entries, %v, want the %d that it had", len(entries), err, len(files))
			}
			for name, want := range files {
				if !bytes.Equal(readBytes(t, r.path(name)), want) {
					t.Errorf("%s changed", name)
				}
			}
		})
	}
	t.Run("a command that makes nothing finds no key", func(t *testing.T) {
		r := newRig(t)
		if k, err := Open(ctx, r.admin, r.dir); k != nil || !errors.Is(err, ErrNotSetUp) {
			t.Errorf("Open = %v, %v, want %v", k, err, ErrNotSetUp)
		}
		if entries, err := os.ReadDir(r.dir); err != nil || len(entries) != 0 {
			t.Errorf("Open left %d entries, %v, want none", len(entries), err)
		}
	})
}

func TestTheAgentKeySignsInItsFiveNamespacesAndNoOther(t *testing.T) {
	r := newRig(t)
	k, err := Ensure(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	msg := []byte("a message")
	tests := []struct {
		namespace string
		signs     bool
	}{
		{readauth.Namespace, true},
		{readauth.CallNamespace, true},
		{agentdoc.NamespaceJoin, true},
		{agentdoc.NamespaceRequest, true},
		{agentdoc.NamespaceAsk, true},
		{policydoc.Namespace, false},
		{agentdoc.NamespaceInvite, false},
		{bundle.NamespaceRevokeAgent, false},
	}
	for _, tc := range tests {
		t.Run(tc.namespace, func(t *testing.T) {
			armored, err := sshsig.Sign(k, tc.namespace, msg)
			if tc.signs {
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if _, err := sshsig.Verify([]ssh.PublicKey{pub}, tc.namespace, msg, armored); err != nil {
					t.Errorf("the signature does not verify: %v", err)
				}
				return
			}
			if !errors.Is(err, keys.ErrAgentNamespace) {
				t.Errorf("Sign = %v, want %v", err, keys.ErrAgentNamespace)
			}
		})
	}
	if _, err := k.Sign(rand.Reader, []byte("bytes that are no preimage")); !errors.Is(err, keys.ErrAgentNamespace) {
		t.Errorf("signing bytes that are no preimage = %v, want %v", err, keys.ErrAgentNamespace)
	}

	service, err := svc.New("https://coordinator.example", svc.LeafPin([]byte("leaf")).String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	aud, err := readauth.Audience("123e4567-e89b-42d3-a456-426614174000", service)
	if err != nil {
		t.Fatal(err)
	}
	header, err := k.Read(aud, "/tilism.access.agent.v1.AgentService/GetPolicy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := readauth.Parse(header); err != nil || tok.Claims().Key != ssh.FingerprintSHA256(pub) {
		t.Errorf("the read token is %v, %v, want one that names the agent key", tok, err)
	}
	call, err := k.Call(aud, "/tilism.access.agent.v1.AgentService/GetPolicy", []byte("body"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := readauth.ParseCall(call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.CheckBody([]byte("body"), pub); err != nil {
		t.Errorf("the call token does not cover the body that it was made for: %v", err)
	}
}

func TestTheAgentDirectoryRefusesWhatIsNotPrivate(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, r *rig)
	}{
		{"a directory that the group may enter", func(t *testing.T, r *rig) {
			if err := os.Chmod(r.dir, 0o770); err != nil { //nolint:gosec // G302: the group access that the test needs the guard to refuse
				t.Fatal(err)
			}
		}},
		{"a link to a private directory", func(t *testing.T, r *rig) {
			link := filepath.Join(t.TempDir(), "agent")
			if err := os.Symlink(r.dir, link); err != nil {
				t.Fatal(err)
			}
			r.dir = link
		}},
		{"a link at the key file", func(t *testing.T, r *rig) {
			elsewhere := filepath.Join(t.TempDir(), "key")
			plantKey(t, elsewhere, r.store)
			if err := os.Symlink(elsewhere, r.path(SealedKeyFile)); err != nil {
				t.Fatal(err)
			}
			r.save(t, Record{KeyStore: r.store.Name()})
		}},
		{"a FIFO at the key file", func(t *testing.T, r *rig) {
			if err := syscall.Mkfifo(r.path(SealedKeyFile), 0o600); err != nil {
				t.Fatal(err)
			}
			r.save(t, Record{KeyStore: r.store.Name()})
		}},
		{"a key file that the group may read", func(t *testing.T, r *rig) {
			plantKey(t, r.path(SealedKeyFile), r.store)
			if err := os.Chmod(r.path(SealedKeyFile), 0o644); err != nil { //nolint:gosec // G302: the group access that the test needs the guard to refuse
				t.Fatal(err)
			}
			r.save(t, Record{KeyStore: r.store.Name()})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			tc.setup(t, &r)
			if k, err := Ensure(t.Context(), r.admin, r.dir); k != nil || err == nil {
				t.Errorf("Ensure = %v, %v, want a refusal", k, err)
			}
			if r.store.Opens() != 0 {
				t.Errorf("the store was asked to open a key %d times, want 0", r.store.Opens())
			}
		})
	}
}

func marshalWith(t *testing.T, full Record, edit func(*Record)) string {
	t.Helper()
	edit(&full)
	raw, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAgentJSONRefusesWhatThisVersionDidNotWrite(t *testing.T) {
	full := Record{
		Anchor: &Anchor{Hash: "sha256:" + strings.Repeat("a", 64), Version: 3}, InviteID: testInvite, Key: "ssh-ed25519 AAAA", KeyStore: "fake-store",
		Name: "deploy-bot", Service: &Service{Pin: svc.LeafPin([]byte("a certificate")).String(), URL: "https://coordinator.example"}, Tenant: testTenant, Version: 1,
	}
	r := newRig(t)
	r.save(t, full)
	if got := r.load(t); *got.Anchor != *full.Anchor || *got.Service != *full.Service || got.Name != full.Name || got.Key != full.Key || got.Tenant != full.Tenant || got.InviteID != full.InviteID {
		t.Errorf("a saved record loads as %+v, want %+v", got, full)
	}

	tests := []struct{ name, file string }{
		{"a version that is not 1", `{"version":2}`},
		{"no version", `{"key_store":"fake-store"}`},
		{"a field that this version does not know", `{"version":1,"nickname":"x"}`},
		{"2 values", `{"version":1}{"version":1}`},
		{"a file over its cap", `{"version":1,"name":"` + strings.Repeat("a", maxRecord) + `"}`},
		{"a tenant with no service, invite and anchor", `{"version":1,"tenant":"` + testTenant + `"}`},
		{"a name with no join", `{"version":1,"name":"deploy-bot"}`},
		{"an invite that is not an invite ID", `{"version":1,"invite_id":"i-1"}`},
		{"the owner's name for an agent", marshalWith(t, full, func(r *Record) { r.Name = policydoc.OwnerWho })},
		{"an anchor with no hash", marshalWith(t, full, func(r *Record) { r.Anchor = &Anchor{Version: 3} })},
		{"a tenant that is no tenant", marshalWith(t, full, func(r *Record) { r.Tenant = "acme" })},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			if err := os.WriteFile(r.path(RecordFile), []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			if rec, err := Load(r.dir); err == nil {
				t.Errorf("Load = %+v, want a refusal", rec)
			}
			if k, err := Ensure(t.Context(), r.admin, r.dir); k != nil || err == nil {
				t.Errorf("Ensure = %v, %v, want a refusal", k, err)
			}
			if present, err := Present(r.dir); present || err != nil {
				t.Errorf("a key was made beside a record that could not be read: Present = %v, %v", present, err)
			}
		})
	}
}

func TestAnAgentJSONDialsAsTheServiceItsPinNames(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "agent-leaf-pin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var withCA Record
	if err := json.Unmarshal(raw, &withCA); err != nil {
		t.Fatal(err)
	}
	withCA.Service.Pin = svc.CAPin([]byte("a root")).String()
	caRaw, err := json.Marshal(withCA)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		ca   bool
	}{
		{"a leaf pin", raw, false},
		{"a CA pin", caRaw, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			if err := os.WriteFile(r.path(RecordFile), tc.raw, 0o600); err != nil {
				t.Fatal(err)
			}
			rec := r.load(t)
			got, err := rec.CoordinatorService()
			if err != nil {
				t.Fatalf("CoordinatorService of the record: %v", err)
			}
			if tc.ca {
				if !got.RootFromHandshake() || got.Root() != nil || got.URL() != rec.Service.URL || got.Pin().String() != rec.Service.Pin {
					t.Errorf("CoordinatorService = %+v, want the record's URL and CA pin with its root left to the handshake", got)
				}
				return
			}
			want, err := svc.New(rec.Service.URL, rec.Service.Pin, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("CoordinatorService = %+v, want %+v", got, want)
			}
		})
	}
	if _, err := (Record{}).CoordinatorService(); !errors.Is(err, errNoService) {
		t.Errorf("CoordinatorService of a record with no service = %v, want %v", err, errNoService)
	}
}

func TestTheAgentKeyUnderAPassphraseStartsNoHolderAndAsksEachTime(t *testing.T) {
	r := newRig(t)
	r.store.DetectErr = secretstore.ErrNoStore
	var prompts []string
	var notice bytes.Buffer
	r.admin.Terminal, r.admin.Err = true, &notice
	r.admin.Passphrase = func(prompt string) ([]byte, error) {
		prompts = append(prompts, prompt)
		return []byte("correct horse"), nil
	}
	r.admin.StartReadAgent = func(context.Context, func(string) string, string, ssh.PublicKey, []byte) error {
		t.Error("a holder was started for the agent key")
		return nil
	}
	made, err := Ensure(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 2 {
		t.Errorf("making the key asked %d times, want 2 (the passphrase and its repeat)", len(prompts))
	}
	opened, err := Open(t.Context(), r.admin, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 3 || !sameKey(made.PublicKey(), opened.PublicKey()) {
		t.Errorf("after the open, %d questions and key %s, want 3 and the key that was made", len(prompts), ssh.FingerprintSHA256(opened.PublicKey()))
	}
	for _, p := range append(prompts, notice.String()) {
		if strings.Contains(p, "read key") {
			t.Errorf("%q speaks of the read key", p)
		}
	}
	if !strings.Contains(notice.String(), "agent") {
		t.Errorf("the notice is %q, want it to speak of the agent's key", notice.String())
	}
	if rec := r.load(t); rec.KeyStore != "passphrase" {
		t.Errorf("the record names the store %q, want passphrase", rec.KeyStore)
	}
}

func TestPresentMeansThatAnEntryIsAtTheKeyFile(t *testing.T) {
	r := newRig(t)
	if got, err := Present(filepath.Join(r.dir, "missing")); got || err != nil {
		t.Errorf("a directory that is not there: Present = %v, %v, want false", got, err)
	}
	if got, err := Present(r.dir); got || err != nil {
		t.Errorf("an empty directory: Present = %v, %v, want false", got, err)
	}
	if err := os.Symlink("nowhere", r.path(SealedKeyFile)); err != nil {
		t.Fatal(err)
	}
	if got, err := Present(r.dir); !got || err != nil {
		t.Errorf("a link at the key file: Present = %v, %v, want true, because it is not for the probe to judge it", got, err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Present(file); err == nil {
		t.Error("a directory that is a file: Present reported no error")
	}
}
