package sshsig

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

// twinSigner signs as the FIDO twin of an Ed25519 signer, so its signatures verify under the twin key. A fixedSigner
// would not do: its signature never verifies, so Prune would drop it whether or not Merge kept it.
type twinSigner struct {
	ssh.Signer
	twin ssh.PublicKey
}

func (s twinSigner) PublicKey() ssh.PublicKey { return s.twin }

func (s twinSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	app, hash := sha256.Sum256([]byte(skApplication)), sha256.Sum256(data)
	rest := binary.BigEndian.AppendUint32([]byte{userPresence}, 1)
	sig, err := s.Signer.Sign(r, slices.Concat(app[:], rest, hash[:]))
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: sig.Blob, Rest: rest}, nil
}

func TestMerge(t *testing.T) {
	msg := []byte("a document")
	a, b, outsider := ecdsaSigner(t, elliptic.P256()), ed25519Signer(t), ed25519Signer(t)
	base := []ssh.PublicKey{a.PublicKey(), b.PublicKey()}
	flip := func(s *ssh.Signature) { s.Blob[len(s.Blob)-1] ^= 1 }
	heldA, otherA, signedB := mustSign(t, a, msg), mustSign(t, a, msg), mustSign(t, b, msg)
	forgedA, forgedB := forge(t, a, msg, forgery{SigMutate: flip}), forge(t, b, msg, forgery{SigMutate: flip})

	twinSigned := mustSign(t, twinSigner{b, skTwinOf(t, b.PublicKey())}, msg)

	many := make([]ssh.Signer, MaxSignatures+1)
	manyKeys := make([]ssh.PublicKey, len(many))
	manySigned := make([][]byte, len(many))
	for i := range many {
		many[i] = ed25519Signer(t)
		manyKeys[i], manySigned[i] = many[i].PublicKey(), mustSign(t, many[i], msg)
	}

	for _, c := range []struct {
		name      string
		namespace string // testNamespace when empty
		keys      []ssh.PublicKey
		held      [][]byte
		incoming  [][]byte
		want      [][]byte
		wantErr   error
	}{
		{name: "a held signature wins over an arrival by the same key", held: [][]byte{heldA}, incoming: [][]byte{otherA}, want: [][]byte{heldA}},
		{name: "an arrival by a key outside the keys is dropped", held: [][]byte{heldA}, incoming: [][]byte{mustSign(t, outsider, msg)}, want: [][]byte{heldA}},
		{name: "a signature that fails to verify displaces no held signature", held: [][]byte{heldA}, incoming: [][]byte{forgedA, forgedB, []byte("junk")}, want: [][]byte{heldA}},
		{name: "a held signature that fails to verify is dropped", held: [][]byte{forgedA}, want: nil},
		{name: "a held signature by the FIDO twin of a key does not take the place of the key's own", keys: []ssh.PublicKey{b.PublicKey()}, held: [][]byte{twinSigned}, incoming: [][]byte{signedB}, want: [][]byte{signedB}},
		{name: "an arrival by 1 of 16 held signers is not counted as a 17th signer", keys: manyKeys[:MaxSignatures], held: manySigned[:MaxSignatures], incoming: [][]byte{manySigned[0]}, want: manySigned[:MaxSignatures]},
		{name: "an arrival by a new key is added after the held ones", held: [][]byte{heldA}, incoming: [][]byte{signedB}, want: [][]byte{heldA, signedB}},
		{name: "16 signers are kept", keys: manyKeys[:MaxSignatures], incoming: manySigned[:MaxSignatures], want: manySigned[:MaxSignatures]},
		{name: "17 signers are refused", keys: manyKeys, held: manySigned[:1], incoming: manySigned[1:], wantErr: ErrSignatureCount},
		{name: "a namespace outside the grammar is refused", namespace: "a b", held: [][]byte{heldA}, wantErr: ErrNamespace},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys, namespace := c.keys, c.namespace
			if keys == nil {
				keys = base
			}
			if namespace == "" {
				namespace = testNamespace
			}
			got, err := Merge(namespace, keys, msg, c.held, c.incoming)
			if !errors.Is(err, c.wantErr) {
				t.Fatalf("error %v, want %v", err, c.wantErr)
			}
			if !slices.EqualFunc(got, c.want, bytes.Equal) {
				t.Fatalf("kept %d signatures, want %d, or they differ", len(got), len(c.want))
			}
			if len(got) > 0 {
				if _, err := CheckAll(keys, namespace, msg, got, len(got)); err != nil {
					t.Errorf("the merged list fails CheckAll: %v", err)
				}
			}
		})
	}
}
