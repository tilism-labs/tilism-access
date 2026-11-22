package sshsig

import (
	"bytes"
	"crypto/elliptic"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPruneLeavesNoSignatureThatCanFailAWholeList(t *testing.T) {
	msg := []byte("a record")
	a, b, c, d := ed25519Signer(t), ecdsaSigner(t, elliptic.P256()), ed25519Signer(t), ed25519Signer(t)
	flip := func(s *ssh.Signature) { s.Blob[len(s.Blob)-1] ^= 1 }
	signedA, signedC, signedD := mustSign(t, a, msg), mustSign(t, c, msg), mustSign(t, d, msg)
	list := [][]byte{
		forge(t, d, msg, forgery{SigMutate: flip}),
		signedA,
		forge(t, b, msg, forgery{SigMutate: flip}),
		[]byte("junk"),
		forge(t, c, msg, forgery{BlobNamespace: ptr("tlmaccess-other")}),
		mustSign(t, a, msg),
		signedC,
		signedD,
	}
	kept := Prune(testNamespace, msg, list)
	want := [][]byte{signedA, signedC, signedD}
	if len(kept) != len(want) {
		t.Fatalf("kept %d signatures, want %d", len(kept), len(want))
	}
	for i := range want {
		if !bytes.Equal(kept[i], want[i]) {
			t.Errorf("kept[%d] is not the expected signature", i)
		}
	}
	trusted := []ssh.PublicKey{a.PublicKey(), b.PublicKey(), c.PublicKey(), d.PublicKey()}
	if _, err := CheckAll(trusted, testNamespace, msg, list, 1); err == nil {
		t.Fatal("the unpruned list passed a host that trusts the forged key, so the test shows nothing")
	}
	if _, err := CheckAll(trusted, testNamespace, msg, kept, 1); err != nil {
		t.Errorf("a host that trusts the forged key refused the pruned list: %v", err)
	}

	for _, r := range []struct {
		name      string
		namespace string
		list      [][]byte
	}{
		{"a list over the signature cap", testNamespace, slices.Repeat([][]byte{signedA}, MaxSignatures+1)},
		{"a namespace outside the grammar", "a b", [][]byte{forge(t, a, msg, forgery{Namespace: ptr("a b")})}},
	} {
		if got := Prune(r.namespace, msg, r.list); got != nil {
			t.Errorf("%s: kept %d, want nil", r.name, len(got))
		}
	}
}
