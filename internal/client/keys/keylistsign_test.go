package keys

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func listOf(t *testing.T, ks ...Key) []byte {
	t.Helper()
	admin := make([]policydoc.AdminKey, len(ks))
	for i, k := range ks {
		admin[i] = policydoc.AdminKey{Key: k.Pub, Label: k.Label, Kind: k.Kind}
	}
	raw, err := policydoc.EncodeKeyList(policydoc.KeyList{AdminKeys: policydoc.NewList(admin...), Policy: policydoc.Hash([]byte("a policy")), Tenant: exampleTenant, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func deviceKeyOf(t *testing.T) Key {
	t.Helper()
	return Key{Label: "phone", Pub: keyLine(softSigner(t).PublicKey()), Storage: kindDevice, Kind: kindDevice}
}

func putKeyFile(t *testing.T, k Key) {
	t.Helper()
	handle, err := handleFile(false)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, k.Signer.Path, string(handle))
}

func pubOf(t *testing.T, k Key) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Pub))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestSignKeyListHasEachKeyButAnotherDevicesAndTheExceptedSignItOnItsOwn(t *testing.T) {
	w := newWorld(t, "", presence)
	laptop, backup, recovery, phone := skKey(w), backupKeyOf(w), recoveryKeyOf(w), deviceKeyOf(t)
	putKeyFile(t, recovery)
	tests := []struct {
		name   string
		keys   []Key
		except []Key
		want   []Key
	}{
		{"every key of a state with a security key backup and another device's key", []Key{laptop, phone, backup}, nil, []Key{laptop, backup}},
		{"the device's own key is the one that signs the pair", []Key{laptop, phone, backup}, []Key{laptop}, []Key{backup}},
		{"a recovery key is asked beside the device's key", []Key{laptop, recovery}, []Key{laptop}, []Key{recovery}},
		{"every key is excepted", []Key{laptop, backup}, []Key{laptop, backup}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			list := listOf(t, tc.keys...)
			var except []ssh.PublicKey
			for _, k := range tc.except {
				except = append(except, pubOf(t, k))
			}
			sigs, err := w.admin.SignKeyList(t.Context(), State{Keys: tc.keys}, list, except...)
			if err != nil {
				t.Fatal(err)
			}
			if len(sigs) != len(tc.want) {
				t.Fatalf("SignKeyList returned %d signatures, want %d", len(sigs), len(tc.want))
			}
			for i, sig := range sigs {
				for _, k := range tc.keys {
					_, err := sshsig.Verify([]ssh.PublicKey{pubOf(t, k)}, policydoc.KeyListNamespace, list, sig)
					if own := k.Label == tc.want[i].Label; own != (err == nil) {
						t.Errorf("signature %d under %s: %v, want it to verify = %v", i, k.Label, err, own)
					}
				}
			}
		})
	}
}

func TestSignKeyListSignsNothingWhenAnyKeyCannot(t *testing.T) {
	tests := []struct {
		name  string
		flags byte
		keys  func(w *world) (keys []Key, list []Key)
		want  []string
	}{
		{"a list that does not name the key", presence, func(w *world) ([]Key, []Key) {
			return []Key{skKey(w), backupKeyOf(w)}, []Key{skKey(w)}
		}, []string{"does not name backup-1"}},
		{"a security key that signs with no touch", untouched, func(w *world) ([]Key, []Key) {
			ks := []Key{skKey(w), backupKeyOf(w)}
			return ks, ks
		}, []string{"backup-1 did not sign the key list", "nothing was signed or published"}},
		{"a recovery key whose file is not there", presence, func(w *world) ([]Key, []Key) {
			ks := []Key{skKey(w), recoveryKeyOf(w)}
			return ks, ks
		}, []string{"backup-1 did not sign", "Put the file back", filepath.Join("keys", backupLabel)}},
		{"a signer that holds another key than the one recorded", presence, func(w *world) ([]Key, []Key) {
			wrong := backupKeyOf(w)
			wrong.Pub = keyLine(softSigner(t).PublicKey())
			ks := []Key{skKey(w), wrong}
			return ks, ks
		}, []string{"backup-1 did not sign", "not the key recorded"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", tc.flags)
			ks, named := tc.keys(w)
			sigs, err := w.admin.SignKeyList(t.Context(), State{Keys: ks}, listOf(t, named...), pubOf(t, ks[0]))
			if err == nil || sigs != nil {
				t.Fatalf("SignKeyList = %d signatures, %v, want an error and none", len(sigs), err)
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
		})
	}
}

func TestKeyListSignersLeaveOutAnotherDevicesKey(t *testing.T) {
	w := newWorld(t, "", presence)
	laptop, backup := skKey(w), backupKeyOf(w)
	got, err := State{Keys: []Key{laptop, deviceKeyOf(t), backup}}.KeyListSigners()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || secretID(keyLine(got[0])) != secretID(laptop.Pub) || secretID(keyLine(got[1])) != secretID(backup.Pub) {
		t.Errorf("KeyListSigners = %v, want the laptop's key and the backup's, in that order", got)
	}
	if _, err := (State{Keys: []Key{{Label: "bad", Pub: "not a key", Kind: signer.StorageSK}}}).KeyListSigners(); err == nil {
		t.Error("KeyListSigners took a key line that is no key")
	}
}

func TestFirstPublishNoticesTellEachBackupWhereItsFileBelongs(t *testing.T) {
	w := newWorld(t, "", presence)
	other := backupKeyOf(w)
	other.Label = "laptop2"
	tests := []struct {
		name string
		keys []Key
		want []string
	}{
		{"a recovery key", []Key{skKey(w), recoveryKeyOf(w)}, []string{recoveryKeyOf(w).Signer.Path, "offline", "tilism key check backup-1"}},
		{"a security key backup", []Key{skKey(w), backupKeyOf(w)}, []string{backupKeyOf(w).Signer.Path + " and " + backupKeyOf(w).Signer.Path + ".pub", "off this device"}},
		{"a security key that is not the backup", []Key{skKey(w), other}, nil},
		{"no backup yet", []Key{skKey(w)}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FirstPublishNotices(State{Keys: tc.keys})
			if (tc.want == nil) != (len(got) == 0) || len(got) > 1 {
				t.Fatalf("FirstPublishNotices = %q, want %d notices", got, min(len(tc.want), 1))
			}
			for _, s := range tc.want {
				if !strings.Contains(got[0], s) {
					t.Errorf("the notice is %q, want it to say %q", got[0], s)
				}
			}
		})
	}
}
