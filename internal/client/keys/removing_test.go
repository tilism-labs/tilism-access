package keys

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestAMarkedKeyNeverSignsAndTheRecoveryKeySignsOnlyWhenNothingElseCan(t *testing.T) {
	tests := []struct {
		name     string
		recovery bool
		file     bool
		mark     []int
		want     string
		errText  string
	}{
		{name: "an unmarked first key signs", want: "laptop"},
		{name: "a marked first key is passed over for the backup key", mark: []int{0}, want: "backup"},
		{name: "the recovery key signs when the only key that signs is marked", recovery: true, file: true, mark: []int{0}, want: "recovery"},
		{name: "the recovery key does not sign while another key can", recovery: true, file: true, want: "laptop"},
		{name: "a marked recovery key does not sign either", recovery: true, file: true, mark: []int{0, 1}, errText: "none of this device's admin keys can sign here"},
		{name: "a recovery key whose file is gone is refused with its path", recovery: true, mark: []int{0}, errText: filepath.Join("keys", recoveryLabels[0])},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := publishedWithBothKeys(t)
			w.setState(t, func(s *State) {
				if tc.recovery {
					s.Keys[1] = recoveryKeyOf(w)
				}
				for _, i := range tc.mark {
					if err := s.MarkRemoving(s.Keys[i].Pub); err != nil {
						t.Fatal(err)
					}
				}
			})
			if tc.file {
				file, err := handleFile(false)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(w.paths.Owner, keysDir, recoveryLabels[0]), string(file))
			}
			g, err := w.admin.SigningGate(t.Context(), w.ownerState(t))
			if tc.errText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errText) {
					t.Fatalf("SigningGate = %v, want an error saying %q", err, tc.errText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			signers := map[string]ssh.Signer{"laptop": w.sk, "backup": w.backup, "recovery": w.recovery}
			if got, want := ssh.FingerprintSHA256(g.PublicKey()), ssh.FingerprintSHA256(signers[tc.want].PublicKey()); got != want {
				t.Errorf("the gate signs with %s, want the %s key, %s", got, tc.want, want)
			}
		})
	}
}

func TestFollowClearsAMarkOnlyWhenTheHeadNoLongerHoldsTheKey(t *testing.T) {
	_, kept := newPubFile(t)
	_, lost := newPubFile(t)
	_, lostRead := newPubFile(t)
	admin := func(lines ...string) policydoc.List[policydoc.AdminKey] {
		var all []policydoc.AdminKey
		for i, l := range lines {
			all = append(all, policydoc.AdminKey{Key: l, Label: "k" + string(rune('a'+i)), Kind: "device"})
		}
		return policydoc.NewList(all...)
	}
	state := func() State {
		return State{Keys: []Key{{Label: "ka", Pub: kept, Kind: kindDevice}, {Label: "kb", Pub: lost, Kind: kindDevice}}, Removing: []string{lost, lostRead}}
	}
	tests := []struct {
		name string
		head policydoc.Doc
		want []string
	}{
		{"a head that holds both marked keys", policydoc.Doc{Version: 2, AdminKeys: admin(kept, lost), ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: lostRead, Device: "kb"})}, []string{lost, lostRead}},
		{"a head that holds the read key only", policydoc.Doc{Version: 2, AdminKeys: admin(kept), ReadKeys: policydoc.NewList(policydoc.ReadKey{Key: lostRead, Device: "ka"})}, []string{lostRead}},
		{"a head that holds neither", policydoc.Doc{Version: 2, AdminKeys: admin(kept)}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := state()
			if err := s.Follow(tc.head, []byte("the head")); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(s.Removing, tc.want) {
				t.Errorf("the marks after the follow are %v, want %v", s.Removing, tc.want)
			}
		})
	}
	t.Run("an accepted policy that drops the keys clears nothing", func(t *testing.T) {
		s := state()
		s.Accepted(policydoc.Doc{Version: 2, AdminThreshold: 1, AdminKeys: admin(kept)}, []byte("the policy"))
		if !slices.Equal(s.Removing, []string{lost, lostRead}) || len(s.Keys) != 2 {
			t.Errorf("after Accepted the marks are %v and the keys %d, want both marks and both keys until a follower reads the head", s.Removing, len(s.Keys))
		}
	})
}

func TestMarkRemovingRefusesALineThatIsNoKeyAndMarksNothing(t *testing.T) {
	_, line := newPubFile(t)
	s := State{}
	if err := s.MarkRemoving(line, "not a key"); err == nil || len(s.Removing) != 0 {
		t.Errorf("MarkRemoving = %v with marks %v, want an error and no marks", err, s.Removing)
	}
	if err := s.MarkRemoving(line, line); err != nil || len(s.Removing) != 1 {
		t.Errorf("MarkRemoving of the same key twice = %v with marks %v, want 1 mark", err, s.Removing)
	}
}

func TestRecordLostRefusesALineThatIsNoKeyAndRecordsNothing(t *testing.T) {
	_, line := newPubFile(t)
	s := State{}
	if err := s.RecordLost(line, "not a key"); err == nil || len(s.RecoveryLost) != 0 {
		t.Errorf("RecordLost = %v with the record %v, want an error and nothing recorded", err, s.RecoveryLost)
	}
	if err := s.RecordLost(line, line); err != nil || len(s.RecoveryLost) != 1 || !s.IsRecoveryLost(line) {
		t.Errorf("RecordLost of the same key twice = %v with the record %v, want 1 key", err, s.RecoveryLost)
	}
	if s.ClearRecoveryLost(); len(s.RecoveryLost) != 0 {
		t.Errorf("the record after the clear is %v, want none", s.RecoveryLost)
	}
}

func TestAStateOfTheBuildBeforeTheMarkLoadsAndSavesWithoutIt(t *testing.T) {
	dir := t.TempDir()
	old := "{\"version\":1,\"keys\":[],\"published\":true,\"head\":{\"version\":3,\"hash\":\"sha256:h\"},\"require\":2}\n"
	writeFile(t, filepath.Join(dir, localstate.StateFile), old)
	s, err := Load(dir)
	if err != nil || len(s.Removing) != 0 || s.Require != 2 {
		t.Fatalf("Load = %+v, %v, want the state with no marks and a threshold of 2 asked", s, err)
	}
	if err := Save(dir, s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, localstate.StateFile)) //nolint:gosec // G304: the test's own temporary directory
	if err != nil || strings.Contains(string(raw), "removing") {
		t.Errorf("the saved state is %q (%v), want no removing field", raw, err)
	}
}
