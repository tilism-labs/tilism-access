package keys

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const keyAddHeading = "`tilism key add LABEL --pub FILE --handle FILE --json` and `tilism key add LABEL --signer-cmd CMD --pub FILE --json`"

func TestKeyChangeIDIsOfTheWireBytesOfTheKeysOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, keyAddHeading)
	tests := []struct {
		name    string
		example int
		want    string
	}{
		{"the security key backup-2", 0, "k-f25aaa477c7bab897cdcead8169a739d"},
		{"the Secure Enclave key mac", 1, "k-1da702ad51c162363053bd5cfe9fcfc9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if len(examples) <= tc.example {
				t.Fatalf("the key add section holds %d json examples, want at least %d", len(examples), tc.example+1)
			}
			var doc struct {
				Key      struct{ Pub string } `json:"key"`
				ChangeID string               `json:"change_id"`
			}
			if err := json.Unmarshal([]byte(examples[tc.example]), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.ChangeID != tc.want {
				t.Fatalf("the example of JSON.md names the change %s, want %s", doc.ChangeID, tc.want)
			}
			if got, err := KeyChangeID(doc.Key.Pub); err != nil || got != tc.want {
				t.Errorf("KeyChangeID of the example's key = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
	t.Run("a line that is no key is refused with the reason", func(t *testing.T) {
		_, err := KeyChangeID("not-a-key-line-of-a-test")
		if !errors.Is(err, names.ErrKey) || !strings.Contains(err.Error(), "is not a public key") {
			t.Errorf("KeyChangeID of text that is no key = %v, want names.ErrKey with the reason that KeyLine gives", err)
		}
	})
}

type stagedWorld struct {
	laptop, m, rm, rz, own, k1, k2, backup, backupSK string
	head                                             policydoc.Doc
}

func newStagedWorld(t *testing.T) stagedWorld {
	t.Helper()
	line := func() string { _, l := newPubFile(t); return l }
	w := stagedWorld{laptop: line(), m: line(), rm: line(), rz: line(), own: line(), k1: line(), k2: line()}
	w.backup, w.backupSK = twinLines(t)
	w.head = policydoc.Doc{
		Version:        4,
		AdminThreshold: 1,
		AdminKeys: policydoc.NewList(
			policydoc.AdminKey{Key: w.laptop, Label: "laptop", Kind: "software"},
			policydoc.AdminKey{Key: w.m, Label: "m", Kind: "software"},
			policydoc.AdminKey{Key: w.backup, Label: "backup", Kind: "software"},
		),
		ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: w.rm, Device: "m"}, policydoc.ReadKey{Key: w.rz, Device: "laptop"}),
	}
	return w
}

// twinLines are the ssh-ed25519 line of a new key and the sk-ssh-ed25519 line that carries the same point, which
// [sshsig.SecretID] counts as 1 key.
func twinLines(t *testing.T) (plain, sk string) {
	t.Helper()
	fido, err := sshsigtest.NewSK(ssh.KeyAlgoSKED25519, 0)
	if err != nil {
		t.Fatal(err)
	}
	crypto, ok := fido.PublicKey().(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("the sk key has no crypto public key")
	}
	point, err := ssh.NewPublicKey(crypto.CryptoPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return keyLine(point), keyLine(fido.PublicKey())
}

func (w stagedWorld) state(mod func(*State)) State {
	s := State{Keys: []Key{{Label: "laptop", Pub: w.laptop, Kind: "software", Storage: "software"}}, ReadKey: w.own, Published: true}
	if mod != nil {
		mod(&s)
	}
	return s
}

func (w stagedWorld) staged(label, pub string) Key {
	return Key{Label: label, Pub: pub, Kind: "software", Storage: "software", Staged: true}
}

func idOf(t *testing.T, maker func(string) (string, error), line string) string {
	t.Helper()
	id, err := maker(line)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestStagedChangesNamesWhatTheStateStagesInRuleThreesOrder(t *testing.T) {
	w := newStagedWorld(t)
	k := func(line string) string { return idOf(t, KeyChangeID, line) }
	d := func(line string) string { return idOf(t, MarkedChangeID, line) }
	tests := []struct {
		name    string
		state   State
		want    []StagedChange
		wantErr error
	}{
		{
			"every kind, in order, and the read key that leaves with its admin key has none",
			w.state(func(s *State) {
				s.Keys = append(s.Keys, w.staged("k1", w.k1), w.staged("k2", w.k2))
				s.ReadKeyStaged = true
				s.Removing = []string{w.rz, w.m, w.rm}
				s.Require = 2
			}),
			[]StagedChange{
				{ID: k(w.k1), Kind: KindKeyAdd, Label: "k1"},
				{ID: k(w.k2), Kind: KindKeyAdd, Label: "k2"},
				{ID: k(w.own), Kind: KindReadKey, Label: "laptop"},
				{ID: d(w.rz), Kind: KindKeyRemove, Label: "laptop"},
				{ID: d(w.m), Kind: KindKeyRemove, Label: "m"},
				{ID: ThresholdChangeID(2), Kind: KindThreshold, Threshold: 2},
			},
			nil,
		},
		{
			"a read key marked alone has an entry under its device",
			w.state(func(s *State) { s.Removing = []string{w.rm} }),
			[]StagedChange{{ID: d(w.rm), Kind: KindKeyRemove, Label: "m"}},
			nil,
		},
		{
			"a mark of the FIDO twin of the head's admin key is a removal of that key",
			w.state(func(s *State) { s.Removing = []string{w.backupSK} }),
			[]StagedChange{{ID: d(w.backupSK), Kind: KindKeyRemove, Label: "backup"}},
			nil,
		},
		{
			"a threshold that is the head's has none",
			w.state(func(s *State) { s.Require = 1 }),
			nil,
			nil,
		},
		{
			"a mark that the head lacks has none",
			w.state(func(s *State) { s.Removing = []string{w.k1} }),
			nil,
			nil,
		},
		{
			"a staged read key that the head holds has none",
			w.state(func(s *State) { s.ReadKey, s.ReadKeyStaged = w.rz, true }),
			nil,
			nil,
		},
		{
			"a staged admin key and a staged read key of 1 wire key are 1 change twice",
			w.state(func(s *State) {
				s.Keys = append(s.Keys, w.staged("k1", w.k1))
				s.ReadKey, s.ReadKeyStaged = w.k1, true
			}),
			nil,
			ErrDuplicateChange,
		},
		{
			"both twins of 1 key staged as 2 admin keys are 1 change twice",
			w.state(func(s *State) {
				s.Keys = append(s.Keys, w.staged("backup", w.backup), w.staged("backup-sk", w.backupSK))
			}),
			nil,
			ErrDuplicateChange,
		},
		{
			"a mark of both twins of the head's admin key is 1 removal twice",
			w.state(func(s *State) { s.Removing = []string{w.backup, w.backupSK} }),
			nil,
			ErrDuplicateChange,
		},
		{
			"a staged read key that no key here can name",
			State{ReadKey: w.own, ReadKeyStaged: true},
			nil,
			errNoReadKeyDevice,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.state.StagedChanges(w.head)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("StagedChanges = %v, want the error %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("StagedChanges = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAChangeIDBindsTheKeyAndNotItsLabelOrPlace(t *testing.T) {
	w := newStagedWorld(t)
	idsOf := func(staged ...Key) []string {
		t.Helper()
		got, err := State{Keys: staged}.StagedChanges(w.head)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, c := range got {
			ids = append(ids, c.ID)
		}
		return ids
	}
	t.Run("another key under the label has another ID", func(t *testing.T) {
		a, b := idsOf(w.staged("phone", w.k1)), idsOf(w.staged("phone", w.k2))
		if len(a) != 1 || len(b) != 1 || a[0] == b[0] {
			t.Errorf("the IDs of 2 keys staged as phone are %v and %v, want 2 IDs that differ", a, b)
		}
	})
	t.Run("dropping an earlier key leaves a later key's ID", func(t *testing.T) {
		both, later := idsOf(w.staged("a", w.k1), w.staged("b", w.k2)), idsOf(w.staged("b", w.k2))
		if len(both) != 2 || len(later) != 1 || both[1] != later[0] {
			t.Errorf("the IDs are %v and then %v, want the second key's ID to be the same", both, later)
		}
	})
}

func TestStagedChangesAreTheSameAfterASaveAndLoad(t *testing.T) {
	w := newStagedWorld(t)
	s := w.state(func(s *State) {
		s.Keys = append(s.Keys, w.staged("k1", w.k1), w.staged("k2", w.k2))
		s.ReadKeyStaged, s.Removing, s.Require = true, []string{w.rz, w.m}, 2
	})
	before, err := s.StagedChanges(w.head)
	if err != nil || len(before) != 6 {
		t.Fatalf("StagedChanges = %+v, %v, want 6 entries", before, err)
	}
	dir := t.TempDir()
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if after, err := loaded.StagedChanges(w.head); err != nil || !reflect.DeepEqual(after, before) {
		t.Errorf("StagedChanges after a save and load = %+v, %v, want %+v", after, err, before)
	}
}

func TestSealKeyIsStagedOnlyAtAnAdminThresholdOfOne(t *testing.T) {
	w := newStagedWorld(t)
	tests := []struct {
		name      string
		threshold uint64
		store     string
		headSeal  string
		want      bool
	}{
		{"a threshold of 1", 1, "", "", true},
		{"a threshold of 2", 2, "", "", false},
		{"an app device whose head holds an older seal key", 1, appReadKeyStore, "an older seal key", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := w.state(func(s *State) {
				s.ReadKey, s.SealKey, s.ReadKeyStore = w.rz, "a seal key that the head lacks", tc.store
			})
			head := w.head
			head.AdminThreshold = tc.threshold
			head.ReadKeys = policydoc.NewList(
				policydoc.ReadKey{Key: w.rm, Device: "m"},
				policydoc.ReadKey{Key: w.rz, Device: "laptop", SealKey: tc.headSeal},
			)
			if !s.GainsSealKey(head) {
				t.Fatal("GainsSealKey is false, so the row holds nothing of the threshold")
			}
			if got := s.SealKeyStaged(head); got != tc.want {
				t.Errorf("SealKeyStaged = %v, want %v", got, tc.want)
			}
		})
	}
}
