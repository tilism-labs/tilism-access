package keys

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestADeviceThatThisCLIDoesNotSignForGainsNoSealKey(t *testing.T) {
	signerOf := func(kind string) func(*testing.T, *State) {
		return func(_ *testing.T, s *State) { s.Keys[0].Signer = signer.Config{Kind: kind} }
	}
	tests := []struct {
		name   string
		change func(*testing.T, *State)
	}{
		{"a --signer-cmd state that an earlier version saved", func(t *testing.T, s *State) {
			s.Keys[0] = execKeyOf(t, strings.Fields(helper(t)), signer.StorageSoftware)
		}},
		{"a signer of a kind that is not recorded", signerOf("")},
		{"a read key that the app holds", func(_ *testing.T, s *State) { s.ReadKeyStore = appReadKeyStore }},
		{"a --signer-cmd state whose exec key is marked for removal", func(t *testing.T, s *State) {
			signerOf(signer.KindExec)(t, s)
			if err := s.MarkRemoving(s.Keys[0].Pub); err != nil {
				t.Fatal(err)
			}
		}},
		{"a --signer-cmd state whose exec key is gone", func(_ *testing.T, s *State) { s.Keys = s.Keys[1:] }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.saveWithReadKey(t, []Key{skKey(w), recoveryKeyOf(w)})
			w.setState(t, func(s *State) { tc.change(t, s) })
			s := w.ownerState(t)
			made, err := w.admin.EnsureSealKey(t.Context(), w.paths.Owner, &s, nil)
			_, statErr := os.Lstat(filepath.Join(w.paths.Owner, SealedSealKeyFile))
			if made || err != nil || s.SealKey != "" || w.ownerState(t).SealKey != "" || !errors.Is(statErr, fs.ErrNotExist) {
				t.Errorf("EnsureSealKey = %v, %v, the state records %q, and the sealed file is there (%v); want no seal key and no file", made, err, s.SealKey, statErr)
			}
		})
	}
}

func TestASealKeyThatIsThePointOfAKeyOfThePolicyIsDrawnAgain(t *testing.T) {
	taken, fresh := scalarKey(t, 0x21), scalarKey(t, 0x22)
	_, tabletAdmin := newReadKeyPair(t)
	_, tabletRead := newReadKeyPair(t)
	tests := []struct {
		name   string
		tablet func(t *testing.T) Key
		head   func(t *testing.T, s State) *policydoc.Doc
	}{
		{"an admin key of the state", func(t *testing.T) Key { return p256AdminKey(t, "tablet", taken) },
			func(*testing.T, State) *policydoc.Doc { return nil }},
		{"another device's seal key in the head", func(*testing.T) Key {
			return Key{Label: "tablet", Pub: keyLine(tabletAdmin), Storage: kindDevice, Kind: kindDevice}
		},
			func(t *testing.T, s State) *policydoc.Doc {
				head := sealHead(t, s, policydoc.ReadKey{Key: keyLine(tabletRead), Device: "tablet", SealKey: sealKeyOf(taken.PublicKey())})
				return &head
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, "", presence)
			w.saveWithReadKey(t, []Key{skKey(w), tc.tablet(t)})
			var draws int
			w.admin.SealKeys = drawsOf(&draws, taken, fresh)
			s := w.ownerState(t)
			if _, err := w.admin.EnsureSealKey(t.Context(), w.paths.Owner, &s, tc.head(t, s)); err != nil {
				t.Fatal(err)
			}
			if want := sealKeyOf(fresh.PublicKey()); s.SealKey != want || draws != 2 || w.ownerState(t).SealKey != want {
				t.Errorf("the seal key is %q after %d draws, and the saved state records %q; want %q after 2", s.SealKey, draws, w.ownerState(t).SealKey, want)
			}
		})
	}
}
