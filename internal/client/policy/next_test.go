package policy

import (
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func readsOf(list policydoc.List[policydoc.ReadKey]) []policydoc.ReadKey {
	var out []policydoc.ReadKey
	for _, r := range list.All() {
		out = append(out, r)
	}
	return out
}

func TestNextSourcesCarriesTheStagedReadKeyOfARecoveredDevice(t *testing.T) {
	_, head := compileFile(t, "hosts: {}\n", nil)
	newRead := keyN(t, 20)
	recovered := func(staged bool) keys.State {
		return keys.State{
			Keys: []keys.Key{
				{Label: "backup-1", Pub: keyN(t, 21), Kind: "recovery", Signer: signer.Config{Kind: signer.KindFile, Path: "keys/backup-1"}},
				{Label: "phone", Pub: keyN(t, 2), Kind: "device"},
			},
			ReadKey: newRead, ReadKeyStaged: staged,
		}
	}
	headHolding := head
	headHolding.ReadKeys = policydoc.NewList(append(readsOf(head.ReadKeys), policydoc.ReadKey{Key: newRead, Device: "laptop"})...)
	phones := policydoc.ReadKey{Key: keyN(t, 3), Device: "phone"}
	tests := []struct {
		name string
		s    keys.State
		head policydoc.Doc
		want []policydoc.ReadKey
	}{
		{"a staged key that the head lacks joins, as the signing key's", recovered(true), head,
			[]policydoc.ReadKey{phones, {Key: newRead, Device: "backup-1"}}},
		{"a staged key that the head holds is not added twice", recovered(true), headHolding,
			[]policydoc.ReadKey{phones, {Key: newRead, Device: "laptop"}}},
		{"a key that is not staged is the head's list as it is", recovered(false), head, []policydoc.ReadKey{phones}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := NextSources(tc.s, tc.head, "sha256:head", time.Unix(1_700_000_000, 0), time.Hour)
			if got := readsOf(next.ReadKeys); !slices.Equal(got, tc.want) {
				t.Errorf("the next policy's read keys are %v, want %v", got, tc.want)
			}
		})
	}
}
