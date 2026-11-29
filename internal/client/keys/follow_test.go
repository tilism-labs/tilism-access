package keys

import (
	"reflect"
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
