package helper

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const openVector = `{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}`

func TestOpenSealAsksForTheAgreementAndThenAnswersTheNonce(t *testing.T) {
	seal, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	invite, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	var stdin []byte
	for _, c := range []string{openVector, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(invite)))} {
		stdin = append(binary.BigEndian.AppendUint32(stdin, uint32(len(c))), c...) //nolint:gosec // G115: short literals
	}
	call := func(dh []byte) answer {
		req, _ := json.Marshal(request{Op: "open_seal", Stdin: stdin, Agreement: dh,
			SealPub: base64.StdEncoding.EncodeToString(seal.PublicKey().Bytes())})
		var a answer
		if err := json.Unmarshal(Answer(req, nil), &a); err != nil || a.OpenSeal == nil {
			t.Fatalf("got %+v, %v", a, err)
		}
		return a
	}
	enc, err := ecdh.P256().NewPublicKey(call(nil).OpenSeal.Agree)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := seal.ECDH(enc)
	if err != nil {
		t.Fatal(err)
	}
	if got := call(dh).OpenSeal.Nonce; !bytes.Equal(got, bytes.Repeat([]byte{0x11}, 32)) {
		t.Errorf("the nonce is %x, want 32 bytes of 11", got)
	}
}
