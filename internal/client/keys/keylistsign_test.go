package keys

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/gate"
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

func followedRecoveryKeyOf(t *testing.T) Key {
	t.Helper()
	return Key{Label: "spare", Pub: keyLine(softSigner(t).PublicKey()), Storage: kindDevice, Kind: kindRecovery}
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

func TestSignKeyListReturnsWhatItSignedBeforeAKeyThatCannotSign(t *testing.T) {
	tests := []struct {
		name   string
		flags  byte
		keys   func(w *world) (keys []Key, list []Key)
		signed int
		want   []string
		gone   bool
	}{
		{"a list that does not name the key", presence, func(w *world) ([]Key, []Key) {
			return []Key{skKey(w), backupKeyOf(w)}, []Key{skKey(w)}
		}, 0, []string{"does not name backup-1"}, false},
		{"a security key that signs with no touch", untouched, func(w *world) ([]Key, []Key) {
			ks := []Key{skKey(w), backupKeyOf(w)}
			return ks, ks
		}, 0, []string{"backup-1 did not sign the key list", "Nothing was published", "kept with the pair", "asks only the keys that have not signed"}, false},
		{"a recovery key whose file is not there", presence, func(w *world) ([]Key, []Key) {
			ks := []Key{skKey(w), recoveryKeyOf(w)}
			return ks, ks
		}, 0, []string{"recovery-1 did not sign", "Put the file back", filepath.Join("keys", recoveryLabels[0])}, true},
		{"a recovery key whose file is not there, after the backup key signed", presence, func(w *world) ([]Key, []Key) {
			ks := []Key{skKey(w), backupKeyOf(w), recoveryKeyOf(w)}
			return ks, ks
		}, 1, []string{"recovery-1 did not sign", "Put the file back"}, true},
		{"a signer that holds another key than the one recorded", presence, func(w *world) ([]Key, []Key) {
			wrong := backupKeyOf(w)
			wrong.Pub = keyLine(softSigner(t).PublicKey())
			ks := []Key{skKey(w), wrong}
			return ks, ks
		}, 0, []string{"backup-1 did not sign", "not the key recorded"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", tc.flags)
			ks, named := tc.keys(w)
			sigs, err := w.admin.SignKeyList(t.Context(), State{Keys: ks}, listOf(t, named...), pubOf(t, ks[0]))
			if err == nil || len(sigs) != tc.signed {
				t.Fatalf("SignKeyList = %d signatures, %v, want an error and %d signatures", len(sigs), err, tc.signed)
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			if got := KeyListKeyGone(err); got != tc.gone {
				t.Errorf("KeyListKeyGone(%q) = %v, want %v", err, got, tc.gone)
			}
		})
	}
}

// fastRecoveryFiles are 2 recovery key files that ssh-keygen seals under [appRecoveryPassphrase] with 1 round of bcrypt, made
// once per test process, because a file of 16 rounds takes a second to open under the race detector.
var fastRecoveryFiles = sync.OnceValues(func() ([2][2][]byte, error) {
	var out [2][2][]byte
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return out, err
	}
	dir, err := os.MkdirTemp("", "keys-recovery-")
	if err != nil {
		return out, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for i, label := range recoveryLabels {
		path := filepath.Join(dir, label)
		cmd := exec.Command(keygen, "-q", "-t", "ecdsa", "-b", "256", "-a", "1", "-N", appRecoveryPassphrase, "-C", label, "-f", path) //nolint:gosec // G204: the ssh-keygen of the build image, with the test's own arguments
		if msg, err := cmd.CombinedOutput(); err != nil {
			return out, fmt.Errorf("ssh-keygen: %w: %s", err, msg)
		}
		for j, name := range []string{path, path + ".pub"} {
			if out[i][j], err = os.ReadFile(name); err != nil { //nolint:gosec // G304: a file that ssh-keygen just made in this process's own directory
				return out, err
			}
		}
	}
	return out, nil
})

// fastRecoveryKeys writes the [fastRecoveryFiles] beside the owner state, as the Mac app keeps its files. They are not made by
// [Admin.appRecoveryKeys], because its reader's check takes no file of fewer than 16 rounds.
func (w *world) fastRecoveryKeys(t *testing.T) []Key {
	t.Helper()
	files, err := fastRecoveryFiles()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]Key, len(recoveryLabels))
	for i, label := range recoveryLabels {
		path := filepath.Join(filepath.Dir(w.paths.Owner), "app", label)
		writeFile(t, path, string(files[i][0]))
		writeFile(t, path+".pub", string(files[i][1]))
		pub, err := parseKeyLine(files[i][1], path+".pub")
		if err != nil {
			t.Fatal(err)
		}
		out[i] = Key{Label: label, Pub: keyLine(pub), Storage: signer.StorageSoftware, Kind: kindRecovery,
			Signer: signer.Config{Kind: signer.KindFile, Path: path}}
	}
	return out
}

func TestSignKeyListAsksEachRecoveryKeyFileByItsNumberUpTo3Times(t *testing.T) {
	const wrong = "not the passphrase"
	type prompt struct {
		n     int
		again bool
	}
	tests := []struct {
		name    string
		typed   []string
		asked   []prompt
		wantErr string
	}{
		{"the right passphrase for each", []string{appRecoveryPassphrase, appRecoveryPassphrase}, []prompt{{1, false}, {2, false}}, ""},
		{"a wrong passphrase and then the right one", []string{wrong, appRecoveryPassphrase, appRecoveryPassphrase},
			[]prompt{{1, false}, {1, true}, {2, false}}, ""},
		{"an empty answer, which is asked again as a wrong one", []string{"", appRecoveryPassphrase, appRecoveryPassphrase},
			[]prompt{{1, false}, {1, true}, {2, false}}, ""},
		{"3 wrong passphrases", []string{wrong, wrong, wrong, appRecoveryPassphrase}, []prompt{{1, false}, {1, true}, {1, true}},
			"recovery-1 did not sign the key list: the passphrase was wrong 3 times for its key file "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.admin.load = gate.LoadAsking
			recovery := w.fastRecoveryKeys(t)
			ks := append([]Key{skKey(w)}, recovery...)
			list := listOf(t, ks...)
			w.typed = tc.typed
			var asked []string
			answer := w.admin.Passphrase
			w.admin.Passphrase = func(prompt string) ([]byte, error) {
				asked = append(asked, prompt)
				return answer(prompt)
			}
			sigs, err := w.admin.SignKeyList(t.Context(), State{Keys: ks}, list, pubOf(t, ks[0]))
			if tc.wantErr != "" {
				if err == nil || sigs != nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "run tilism publish again") || !KeyListKeyGone(err) || len(w.typed) != 1 {
					t.Fatalf("SignKeyList = %d signatures, %v, with %d answers left; want none, a KeyListKeyGone error saying %q and to run the publish again, and 1 answer left", len(sigs), err, len(w.typed), tc.wantErr)
				}
			} else {
				if err != nil || len(sigs) != len(recovery) {
					t.Fatalf("SignKeyList = %d signatures, %v, want 1 by each recovery key", len(sigs), err)
				}
				for i, sig := range sigs {
					if _, err := sshsig.Verify([]ssh.PublicKey{pubOf(t, recovery[i])}, policydoc.KeyListNamespace, list, sig); err != nil {
						t.Errorf("signature %d does not verify under %s: %v", i, recovery[i].Label, err)
					}
				}
			}
			var want []string
			for _, p := range tc.asked {
				reason := ""
				if p.again {
					reason = fmt.Sprintf("That passphrase does not open recovery key %d of 2.\n", p.n)
				}
				want = append(want, fmt.Sprintf("%sEnter passphrase for recovery key %d of 2 (%s): ", reason, p.n, recovery[p.n-1].Signer.Path))
			}
			if !slices.Equal(asked, want) {
				t.Errorf("the person was asked %q, want %q", asked, want)
			}
		})
	}
}

func TestKeyListSignersLeaveOutAnotherDevicesKey(t *testing.T) {
	w := newWorld(t, "", presence)
	laptop, backup := skKey(w), backupKeyOf(w)
	got, err := State{Keys: []Key{laptop, deviceKeyOf(t), followedRecoveryKeyOf(t), backup}}.KeyListSigners()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || secretID(keyLine(got[0])) != secretID(laptop.Pub) || secretID(keyLine(got[1])) != secretID(backup.Pub) {
		t.Errorf("KeyListSigners = %v, want the laptop's key and the backup's, in that order", got)
	}
	if _, err := (State{Keys: []Key{{Label: "bad", Pub: "not a key", Kind: signer.StorageSK, Signer: signer.Config{Kind: signer.KindSK}}}}).KeyListSigners(); err == nil {
		t.Error("KeyListSigners took a key line that is no key")
	}
}

func TestFirstPublishNoticesTellEachRecoveryKeyFileWhereItBelongs(t *testing.T) {
	w := newWorld(t, "", presence)
	inApp := recoveryKeyOf(w)
	inApp.Signer = appKeyConfig(recoveryLabels[0])
	tests := []struct {
		name string
		keys []Key
		want []string
	}{
		{"a recovery key in a file", []Key{skKey(w), recoveryKeyOf(w)}, []string{recoveryKeyOf(w).Signer.Path, "offline", "tilism key check recovery-1"}},
		{"a recovery key that the app holds", []Key{skKey(w), inApp}, nil},
		{"a security key", []Key{skKey(w), backupKeyOf(w)}, nil},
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
