package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func pubFileOf(t *testing.T, key any) (file, line string) {
	t.Helper()
	pk, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	line = keyLine(pk)
	file = filepath.Join(t.TempDir(), "phone.pub")
	writeFile(t, file, line+" me@phone.example.test\n")
	return file, line
}

func newPubFile(t *testing.T) (file, line string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pubFileOf(t, &priv.PublicKey)
}

func TestKeyAddStagesAKeyForTheFirstPublish(t *testing.T) {
	pubFile, pubLine := newPubFile(t)
	helperCmd := helper(t)
	tests := []struct {
		name    string
		input   string
		label   string
		pubFile string
		want    Key
	}{
		{"another device's public key is kept as a device key with no signer", "", "phone", pubFile,
			Key{Label: "phone", Pub: pubLine, Storage: kindDevice, Kind: kindDevice}},
		{"a key made here goes through the key step and a key check", "2\n" + helperCmd + "\n", "mac", "",
			Key{Label: "mac", Pub: pinLine(t, signertest.Pub()), Storage: signer.StorageSoftware, Kind: signer.StorageSoftware,
				Signer: signer.Config{Kind: signer.KindExec, Cmd: strings.Fields(helperCmd), Presence: true, Pub: signertest.Pub()}, Checked: checkTime.Unix()}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.input, presence)
			first := w.withKey(t)
			if err := w.admin.Add(t.Context(), tc.label, tc.pubFile); err != nil {
				t.Fatal(err)
			}
			if s := w.ownerState(t); !reflect.DeepEqual(s.Keys, []Key{first, tc.want}) || s.Published {
				t.Errorf("saved keys = %+v, want the first key and %+v, unpublished", s.Keys, tc.want)
			}
		})
	}
}

func TestAKeyAddedAfterAPublishIsStagedAndListedAsUnpublished(t *testing.T) {
	w := newWorld(t, "", presence)
	w.withKey(t)
	w.setState(t, func(s *State) { s.Published = true })
	file, _ := newPubFile(t)
	if err := w.admin.Add(t.Context(), "phone", file); err != nil {
		t.Fatal(err)
	}
	if s := w.ownerState(t); len(s.Keys) != 2 || s.Keys[0].Staged || !s.Keys[1].Staged {
		t.Errorf("the keys after the add are %+v, want laptop held and phone staged", s.Keys)
	}
	w.out.Reset()
	if err := w.admin.List(false); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(w.out.String()), "\n")[4:] {
		fields := strings.Fields(line)
		got = append(got, fields[0]+" "+fields[len(fields)-1])
	}
	if want := []string{"laptop published", "phone unpublished"}; !reflect.DeepEqual(got, want) {
		t.Errorf("key list marks %q, want %q", got, want)
	}
}

func TestKeyAddRefusals(t *testing.T) {
	pubFile, _ := newPubFile(t)
	privateFile := filepath.Join(t.TempDir(), "id")
	writeFile(t, privateFile, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
	tests := []struct {
		name     string
		label    string
		pubFile  func(w *world) string
		noTTY    bool
		prepare  func(t *testing.T, w *world)
		wantText string
	}{
		{"a label that another key has", "laptop", func(*world) string { return pubFile }, false, nil, `already called "laptop"`},
		{"a label that is not an account name", "My Phone", func(*world) string { return pubFile }, false, nil, "a key name starts with"},
		{"a file that holds a private key", "phone", func(*world) string { return privateFile }, false, nil, "does not hold 1 public key"},
		{"a key that is already one of yours", "phone", func(w *world) string {
			file := filepath.Join(t.TempDir(), "laptop.pub")
			writeFile(t, file, keyLine(w.sk.PublicKey())+"\n")
			return file
		}, false, nil, "already one of yours"},
		{"the FIDO twin of a key that is one of yours", "phone", func(w *world) string {
			twin, ok := w.sk.PublicKey().(ssh.CryptoPublicKey)
			if !ok {
				t.Fatal("the sk key has no crypto public key")
			}
			file, _ := pubFileOf(t, twin.CryptoPublicKey())
			return file
		}, false, nil, "already one of yours"},
		{"an ed25519 key, which could be an unencrypted file such as the owner's own ~/.ssh key", "phone", func(*world) string {
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			file, _ := pubFileOf(t, pub)
			return file
		}, false, nil, "enrols itself, where its own key step checks"},
		{"the name of a recovery key", recoveryLabels[1], func(*world) string { return pubFile }, false, nil, "is the name of one of your recovery keys"},
		{"no terminal to ask which key to make", "second", func(*world) string { return "" }, true, nil, "Run tilism key add in one"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.withKey(t)
			w.admin.Terminal = !tc.noTTY
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			before := w.ownerState(t)
			err := w.admin.Add(t.Context(), tc.label, tc.pubFile(w))
			if err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("Add = %v, want an error saying %q", err, tc.wantText)
			}
			if after := w.ownerState(t); !reflect.DeepEqual(after, before) {
				t.Errorf("a refused add changed the state from %+v to %+v", before, after)
			}
		})
	}
}

func TestKeyCheckLeavesAnotherDevicesKeyAlone(t *testing.T) {
	w := newWorld(t, "", presence)
	first := w.withKey(t)
	pubFile, _ := newPubFile(t)
	if err := w.admin.Add(t.Context(), "phone", pubFile); err != nil {
		t.Fatal(err)
	}
	w.setState(t, func(s *State) { s.Keys = append(s.Keys, followedRecoveryKeyOf(t)) })
	if err := w.admin.Check(t.Context(), ""); err != nil {
		t.Fatalf("Check of all keys = %v", err)
	}
	if s := w.ownerState(t); s.Keys[0].Checked != checkTime.Unix() || s.Keys[1].Checked != 0 || s.Keys[0].Label != first.Label {
		t.Errorf("checked times %d and %d, want the first key checked and the device key not", s.Keys[0].Checked, s.Keys[1].Checked)
	}
	for _, label := range []string{"phone", "spare"} {
		if err := w.admin.Check(t.Context(), label); err == nil || !strings.Contains(err.Error(), "signer is not on this device") {
			t.Errorf("Check of %s = %v, want a refusal that says its signer is not on this device", label, err)
		}
	}
}
