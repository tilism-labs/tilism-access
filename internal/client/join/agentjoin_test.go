package join

import (
	"errors"
	"io"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tilism-access/pkg/proto/owner/v1/ownerv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

type countingSigner struct {
	ssh.Signer
	pub  ssh.PublicKey
	made int
}

func (c *countingSigner) PublicKey() ssh.PublicKey {
	if c.pub != nil {
		return c.pub
	}
	return c.Signer.PublicKey()
}

func (c *countingSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	c.made++
	return c.Signer.Sign(r, data)
}

// fidoTwin is the invite key of a token with an application string added, which whoever holds the invite key's secret
// can sign as.
func fidoTwin(t *testing.T, k ssh.PublicKey) ssh.PublicKey {
	t.Helper()
	wire := ssh.Marshal(struct {
		Name        string
		Point       []byte
		Application string
	}{ssh.KeyAlgoSKED25519, k.Marshal()[len(k.Marshal())-32:], "ssh:"})
	twin, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	return twin
}

func TestNewJoinRefusesAnAgentKeyThatIsTheInviteKey(t *testing.T) {
	p := newPending(t, headOf(t, newVerifier(t), edSigner(t, 3), tenantID), 1)
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	invite := edSigner(t, 1)
	for _, row := range []struct {
		name   string
		agent  *countingSigner
		wantOK bool
	}{
		{"a key of the machine's own", &countingSigner{Signer: edSigner(t, 9)}, true},
		{"the invite key", &countingSigner{Signer: invite}, false},
		{"the FIDO twin of the invite key", &countingSigner{Signer: invite, pub: fidoTwin(t, invite.PublicKey())}, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			doc, err := tok.NewJoin(row.agent.PublicKey(), frozen)
			if err == nil {
				_, err = tok.SignJoin(doc, row.agent)
			}
			made := 0
			if row.wantOK {
				made = 1
			}
			if (err == nil) != row.wantOK || row.agent.made != made {
				t.Errorf("got %v after %d signatures by the machine's key, want ok %v and %d", err, row.agent.made, row.wantOK, made)
			}
		})
	}
}

func TestNewJoinRefusesWhatItCouldNotSign(t *testing.T) {
	p := newPending(t, headOf(t, newVerifier(t), edSigner(t, 3), tenantID), 1)
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	agent := edSigner(t, 9)
	if _, err := tok.NewJoin(nil, frozen); err == nil {
		t.Error("a join was made for no key")
	}
	if _, err := tok.NewJoin(agent.PublicKey(), time.Unix(0, 0)); err == nil {
		t.Error("a join was dated before 1970")
	}
	tok.Forget()
	if _, err := tok.NewJoin(agent.PublicKey(), frozen); !errors.Is(err, ErrForgotten) {
		t.Errorf("NewJoin after Forget gave %v, want %v", err, ErrForgotten)
	}
	if _, err := tok.SignJoin([]byte("{}"), agent); !errors.Is(err, ErrForgotten) {
		t.Errorf("SignJoin after Forget gave %v, want %v", err, ErrForgotten)
	}
}

func TestTheTokenSignersSignAsTheInviteKeyForTheirOwnProcedureOnly(t *testing.T) {
	h := headOf(t, newVerifier(t), edSigner(t, 3), tenantID)
	p := newPending(t, h, 1)
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	dtok, err := newDevicePending(t, h, 1).DeviceToken(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return frozen }
	const aud = tenantID + " " + serviceURL + " " + servicePin
	const getInvite, joinInvite = agentv1connect.AgentServiceGetInviteProcedure, agentv1connect.AgentServiceJoinInviteProcedure
	read, err := tok.ReadSigner(clock)(aud, getInvite, nil)
	if err != nil {
		t.Fatal(err)
	}
	call, err := tok.CallSigner(clock)(aud, joinInvite, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	wantKey := ssh.FingerprintSHA256(edSigner(t, 1).PublicKey())
	readToken, err := readauth.Parse(read)
	if err != nil {
		t.Fatal(err)
	}
	callToken, err := readauth.ParseCall(call)
	if err != nil {
		t.Fatal(err)
	}
	if c := readToken.Claims(); c.Key != wantKey || c.Aud != aud || c.Proc != getInvite {
		t.Errorf("the read token is for %+v, want the invite key %s, %s and %s", c, wantKey, aud, getInvite)
	}
	if c := callToken.Claims(); c.Key != wantKey || c.Aud != aud || c.Proc != joinInvite {
		t.Errorf("the call token is for %+v, want the invite key %s, %s and %s", c, wantKey, aud, joinInvite)
	}
	deviceRead, err := dtok.ReadSigner(clock)(aud, getInvite, nil)
	if err != nil {
		t.Fatal(err)
	}
	deviceReadToken, err := readauth.Parse(deviceRead)
	if err != nil {
		t.Fatal(err)
	}
	if c := deviceReadToken.Claims(); c.Key != wantKey || c.Aud != aud || c.Proc != getInvite {
		t.Errorf("the device token's read token is for %+v, want the invite key %s, %s and %s", c, wantKey, aud, getInvite)
	}
	for _, row := range []struct {
		name string
		sign coordinator.Signer
		proc string
	}{
		{"the read signer for JoinInvite", tok.ReadSigner(clock), joinInvite},
		{"the call signer for GetInvite", tok.CallSigner(clock), getInvite},
		{"the read signer for a procedure that agents call", tok.ReadSigner(clock), agentv1connect.AgentServiceGetPolicyProcedure},
		{"the call signer for a procedure that agents call", tok.CallSigner(clock), agentv1connect.AgentServiceCreateRequestProcedure},
		{"the call signer for an owner procedure", tok.CallSigner(clock), ownerv1connect.OwnerServicePublishPolicyProcedure},
		{"the read signer for no procedure", tok.ReadSigner(clock), ""},
		{"the device token's read signer for an owner procedure", dtok.ReadSigner(clock), ownerv1connect.OwnerServiceGetPolicyProcedure},
		{"the device token's call signer for GetInvite", dtok.CallSigner(clock), getInvite},
		{"the device token's proof signer for JoinInvite", dtok.ProveSigner(clock), joinInvite},
	} {
		if got, err := row.sign(aud, row.proc, []byte("{}")); !errors.Is(err, ErrInviteKeyProcedure) || got != "" {
			t.Errorf("%s gave a token of %d bytes and %v, want no token and %v", row.name, len(got), err, ErrInviteKeyProcedure)
		}
	}
	p.Forget()
	for name, sign := range map[string]func() (string, error){
		"read": func() (string, error) { return tok.ReadSigner(clock)(aud, getInvite, nil) },
		"call": func() (string, error) { return tok.CallSigner(clock)(aud, joinInvite, nil) },
	} {
		if _, err := sign(); !errors.Is(err, ErrForgotten) {
			t.Errorf("the %s signer after Forget gave %v, want %v", name, err, ErrForgotten)
		}
	}
}
