package join

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	agentv1 "github.com/tilism-labs/tilism-access/pkg/proto/agent/v1"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const openVectorSeal = `{"invite_id":"1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f","recipients":[{"device":"laptop","key":"BFUPRxAD89+Xw99QaseX9nIfsaH7e49vg9IkSYplyI4kE2CT1wEuUJpzcVy9CwCjzA/0tcAbP/oZarH7MnA2uOY=","sealed":"BJ00aqvhRm21AGdJrlJR91kSojNrUCJUDynx29yY6jI2LBKWtwJ7tZIU1ZcXe3zJDsxyrr6icpsWGAu6ich8h1e5+cEiVxU7PT2twUXM0pKlO3FOeCepRG4am7cPFCAzkNkJpDQ8VQyAvJBnF4urJZ4="},{"device":"phone","key":"BFkat3HrvP1tnLkJTRBlKK3Rpp1EwsH2J/CJ7Fi5xhrfn05qvw0EXAxpOjxorXyXynK+ZN70om/s0mPdmKkngPA=","sealed":"BCCcMXtjeTXdPaHFT2NJXfsx+X0pPfCFcQMgWVyarLg/3eTGn8F6DHTCDMaSZi8EmJK6N6S6R9LHDNipmYY5H5t95/qwmyCqkDH+60lKUVs1IY8C1sb/gw8X+JMRfdR4vcmNgt+4oNidV9Xc6G4/RKo="}],"tenant":"0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77","version":7}`

func TestTheWorkedInviteGivesTheSameCodeOnBothSides(t *testing.T) {
	const inviteHash = "c1c1d219cf90f047584e73d64972ac013fa66d395950607ecc22efabe065bdfa"
	admin := edSigner(t, 3)
	agentKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24"))
	if err != nil {
		t.Fatal(err)
	}
	raw := inviteFor(t, tenantID, 1_700_000_900)
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != inviteHash {
		t.Fatalf("the invite hashes to %x, want pairing.md's %s", sum, inviteHash)
	}
	sig, err := sshsig.Sign(admin, agentdoc.NamespaceInvite, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := agentdoc.VerifyInvite(t.Context(), newVerifier(t), []ssh.PublicKey{admin.PublicKey()}, tenantID, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	sealKey := func(scalar byte) *ecdh.PrivateKey {
		k, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{scalar}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	readKey := func(device string, seed, scalar byte) policydoc.ReadKey {
		return policydoc.ReadKey{Key: keyLine(readSigner(t, seed).PublicKey()), Device: device, SealKey: base64.StdEncoding.EncodeToString(sealKey(scalar).PublicKey().Bytes())}
	}
	head := policydoc.Doc{Tenant: tenantID, Version: 7, ReadKeys: policydoc.NewList(readKey("laptop", 0x61, 2), readKey("phone", 0x62, 3))}
	nonce, err := agentdoc.OpenInvite(verified, head, "laptop", sealKey(2), []byte(openVectorSeal))
	if err != nil {
		t.Fatal(err)
	}

	var shown bytes.Buffer
	tok := Token{tokenBody{name: agentName, acct: keys.Account{Tenant: tenantID}, inviteID: strings.Repeat("1f", 16), inviteHash: sha256.Sum256(raw)}}
	agent := &joiner{tok: tok, agentKey: agentKey, in: JoinInput{Out: &shown}, deadline: frozen.Add(InviteLife)}
	served := &agentv1.GetInviteResponse{
		State: ownerv1.InviteState_INVITE_STATE_JOINED, Invite: &commonv1.Signed{Payload: raw},
		Reveals: []*ownerv1.InviteReveal{{Device: "laptop", Reveal: nonce}},
	}
	if err := agent.takeReveal(served); err != nil {
		t.Fatal(err)
	}
	if want := "Your pairing code is 65E6-H7P0. Type it on laptop to approve this agent.\n"; shown.String() != want {
		t.Errorf("the agent showed %q, want %q", shown.String(), want)
	}

	joined := &Joined{agent: agentName, tenant: tenantID, inviteID: strings.Repeat("1f", 16), expires: time.Unix(1_700_000_900, 0), verified: verified, key: agentKey}
	expected, err := joined.Expect("laptop", nonce)
	if err != nil {
		t.Fatal(err)
	}
	m, err := expected.Match([]byte("65E6-H7P0"), frozen)
	if err != nil || !bytes.Equal(m.Key().Marshal(), agentKey.Marshal()) {
		t.Errorf("the approver gave %v for the code that the agent shows, want the join's key", err)
	}
	// An agent-invite's code crosses by typing alone, so a scan of it is no input at all.
	scan := "tlmaccess-pair:1:device-invite:" + strings.Repeat("1f", 16) + ":laptop:code:65E6H7P0"
	if _, err := expected.MatchScan([]byte(scan), frozen); !errors.Is(err, ErrWayClosed) {
		t.Errorf("the agent's approver took a scan with %v, want %v", err, ErrWayClosed)
	}
	expected.Forget()
	if _, err := expected.Match([]byte("65E6-H7P0"), frozen); !errors.Is(err, ErrNoJoin) {
		t.Errorf("a forgotten code gave %v for the code that the agent shows, want %v, which counts as no miss", err, ErrNoJoin)
	}
}

func TestTheWorkedDeviceInviteGivesTheSameCodeOnBothSides(t *testing.T) {
	tok, _ := workedToken(t)
	nonce := bytes.Repeat([]byte{0x11}, agentdoc.NonceSize)
	served, err := tok.ServedInvite([]byte(workedDeviceInvite))
	if err != nil {
		t.Fatal(err)
	}
	if err := served.CheckReveal("laptop", nonce); err != nil {
		t.Fatal(err)
	}
	code, err := tok.Code("laptop", edSigner(t, 6).PublicKey(), nonce)
	if err != nil || code != "4143E0PF" {
		t.Fatalf("the device's code is %q (%v), want pairing.md's 4143E0PF", code, err)
	}
	expected, err := workedDeviceJoined(t).ExpectDevice("laptop", nonce, workedHead, openPins(t, t.TempDir(), frozen))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expected.Match([]byte(code), frozen.Add(time.Minute)); err != nil {
		t.Errorf("the approver at the token's head refused the device's code: %v", err)
	}
}
