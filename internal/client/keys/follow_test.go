package keys

import (
	"reflect"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/sshsigtest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestFollowKeepsTheKeyWhoseFIDOTwinTheHeadHolds(t *testing.T) {
	sk, err := sshsigtest.NewSK(ssh.KeyAlgoSKECDSA256, 0)
	if err != nil {
		t.Fatal(err)
	}
	crypto, ok := sk.PublicKey().(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("the sk key has no crypto public key")
	}
	plain, err := ssh.NewPublicKey(crypto.CryptoPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	own := Key{Label: "laptop", Pub: keyLine(plain), Storage: "software", Kind: "software", Signer: signer.Config{Kind: signer.KindExec, Cmd: []string{"helper"}}}
	s := State{Keys: []Key{own}, Published: true, Head: &Head{Version: 1, Threshold: 1}}
	head := policydoc.Doc{Version: 2, AdminThreshold: 1, AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: keyLine(sk.PublicKey()), Label: "laptop", Kind: "software"})}
	if err := s.Follow(head, []byte("the head")); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Keys, []Key{own}) {
		t.Errorf("the keys after the follow are %+v, want only the key that this device signs with, %+v", s.Keys, own)
	}
}

func TestAcceptedRecordsOnlyTheAdminKeysThatARecordedHeadHeldAndDoesNotHold(t *testing.T) {
	_, kept := newPubFile(t)
	_, lost := newPubFile(t)
	headOf := func(lines ...string) policydoc.Doc {
		var all []policydoc.AdminKey
		for i, l := range lines {
			all = append(all, policydoc.AdminKey{Key: l, Label: "k" + string(rune('a'+i)), Kind: "device"})
		}
		return policydoc.Doc{Version: 2, AdminThreshold: 1, AdminKeys: policydoc.NewList(all...)}
	}
	keys := []Key{{Label: "ka", Pub: kept, Kind: kindDevice}, {Label: "kb", Pub: lost, Kind: kindDevice}}
	tests := []struct {
		name  string
		state State
		head  policydoc.Doc
		want  []string
	}{
		{"a head that drops a key of the recorded head", State{Keys: keys, Head: &Head{Version: 1, Threshold: 1}}, headOf(kept), []string{lost}},
		{"a first head that lacks a key of this device's own", State{Keys: keys}, headOf(kept), nil},
		{"a head that holds a dropped key again", State{Keys: keys, Head: &Head{Version: 1, Threshold: 1}, DroppedAdmins: []string{lost}}, headOf(kept, lost), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.state
			s.Accepted(tc.head, []byte("the head"))
			if !slices.Equal(s.DroppedAdmins, tc.want) {
				t.Errorf("the dropped admin keys are %v, want %v", s.DroppedAdmins, tc.want)
			}
		})
	}
}
