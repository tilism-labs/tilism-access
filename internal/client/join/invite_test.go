package join

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestNewInviteMakesOnlyAnInviteThatAReaderAccepts(t *testing.T) {
	v := newVerifier(t)
	admin := edSigner(t, 3)
	h := headOf(t, v, admin, tenantID)

	p := newPending(t, h, 1)
	inv, err := agentdoc.DecodeInvite(p.Document())
	if err != nil {
		t.Fatal(err)
	}
	if inv.Commits.Len() != 1 || inv.Commits.At(0).Device != "mac" {
		t.Errorf("the invite commits to %+v, want 1 commit, to the head's 1 read key with a seal key", inv.Commits)
	}
	inv.Commits = canon.List[agentdoc.CommitEntry]{}
	wantInvite := agentdoc.Invite{
		Agent: agentName, Expires: frozenTS + uint64(InviteLife/time.Second), InviteID: strings.Repeat("1f", 16),
		InviteKey: keyLine(edSigner(t, 1).PublicKey()), Tenant: tenantID, TS: frozenTS,
	}
	if !reflect.DeepEqual(inv, wantInvite) {
		t.Errorf("the invite is %+v, want %+v: the agent, the tenant, the clock, %v of life and the key of the seed", inv, wantInvite, InviteLife)
	}
	tok, err := p.Token(testAccount)
	if err != nil {
		t.Fatal(err)
	}
	text, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeToken(text)
	if err != nil {
		t.Fatal(err)
	}
	version, hash := decoded.Anchor()
	if decoded.Agent() != agentName || decoded.Account() != testAccount || decoded.InviteID() != inv.InviteID || version != headVersion || hash != h.Hash() {
		t.Errorf("the token names %s, %+v, %s and %d %s, want the invite's agent, account and ID and the head's version and hash", decoded.Agent(), decoded.Account(), decoded.InviteID(), version, hash)
	}
	if decoded.InviteHash() != sha256.Sum256(p.Document()) {
		t.Errorf("the token's INVITE_HASH is %x, want the SHA-256 of the invite's bytes, which the admin key signs", decoded.InviteHash())
	}
	if _, err := p.Token(testAccount); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name string
		acct keys.Account
	}{
		{"an account of another tenant", keys.Account{Tenant: otherTenant, URL: serviceURL, Pin: servicePin}},
		{"a URL with a trailing slash, which AccountOf never makes", keys.Account{Tenant: tenantID, URL: serviceURL + "/", Pin: servicePin}},
		{"an account with no URL and no pin", keys.Account{Tenant: tenantID}},
	} {
		if _, err := p.Token(row.acct); err == nil {
			t.Errorf("a token was made for %s", row.name)
		}
	}
	p.Forget()
	if _, err := p.Token(testAccount); !errors.Is(err, ErrForgotten) {
		t.Errorf("a token after Forget gave %v, want %v", err, ErrForgotten)
	}
	if _, err := tok.Encode(); !errors.Is(err, ErrForgotten) {
		t.Errorf("a token that shares the secret encoded after Forget: %v, want %v", err, ErrForgotten)
	}

	other, noSealKey := headOf(t, v, admin, otherTenant), headWith(t, v, admin, tenantID)
	for _, row := range []struct {
		name   string
		rand   *bytes.Reader
		now    time.Time
		agent  string
		head   policydoc.Parsed
		wantIn string
	}{
		{"a head of another tenant", randomOf(1), frozen, agentName, other, "another tenant"},
		{"a head with no seal key, which no device could open the invite under", randomOf(1), frozen, agentName, noSealKey, "seal keys of your policy"},
		{"a clock before 1970", randomOf(1), time.Unix(0, 0), agentName, h, "before 1970"},
		{"a source of randomness that runs out", bytes.NewReader(make([]byte, 20)), frozen, agentName, h, "invite key"},
		{"an agent that is no account name", randomOf(1), frozen, "Agent M", h, "agent"},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := NewInvite(row.rand, row.now, tenantID, row.agent, row.head)
			if err == nil || got != nil || !strings.Contains(err.Error(), row.wantIn) {
				t.Errorf("got %v and %v, want a refusal that says %q", got, err, row.wantIn)
			}
		})
	}
}

func TestPendingVerifyRefusesAJoinItMustNotTrust(t *testing.T) {
	v := newVerifier(t)
	admin, other, coordinator := edSigner(t, 3), edSigner(t, 4), edSigner(t, 5)
	h := headOf(t, v, admin, tenantID)
	agents := agentKeys(t)

	type run struct {
		p      *Pending
		tok    Token
		agent  ssh.Signer
		at     time.Time
		stored *ownerv1.StoredInvite
	}
	handJoin := func(t *testing.T, r *run, edit func(*agentdoc.Join)) *commonv1.Entry {
		j := agentdoc.Join{AgentKey: keyLine(r.agent.PublicKey()), InviteID: r.tok.InviteID(), Tenant: tenantID, TS: frozenTS}
		edit(&j)
		doc, err := canon.Encode(j)
		if err != nil {
			t.Fatal(err)
		}
		sigs, err := r.tok.SignJoin(doc, r.agent)
		if err != nil {
			t.Fatal(err)
		}
		return &commonv1.Entry{Object: doc, Sigs: sigs}
	}
	sign := func(t *testing.T, by ssh.Signer, doc []byte) []byte {
		sig, err := sshsig.Sign(by, agentdoc.NamespaceJoin, doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	good := func(t *testing.T, r *run) { r.stored = storedInvite(t, r.p, admin, joinEntry(t, r.tok, r.agent)) }

	rows := []struct {
		name  string
		agent string
		edit  func(t *testing.T, r *run)
		want  error
	}{
		{name: "a join of an ed25519 agent key", agent: "ed25519", edit: good},
		{name: "a join of an ECDSA agent key", agent: "ecdsa", edit: good},
		{name: "a join of an RSA agent key", agent: "rsa", edit: good},
		{name: "a clock 1 second before expires", agent: "ed25519", edit: func(t *testing.T, r *run) {
			good(t, r)
			r.at = r.p.Expires().Add(-time.Second)
		}},
		{name: "a clock at expires", agent: "ed25519", want: ErrExpired, edit: func(t *testing.T, r *run) {
			good(t, r)
			r.at = r.p.Expires()
		}},
		{name: "an invite whose secret was cleared", agent: "ed25519", want: ErrForgotten, edit: func(t *testing.T, r *run) {
			good(t, r)
			r.p.Forget()
		}},
		{name: "another invite that the same admin key signed", agent: "ed25519", want: ErrNotThisInvite, edit: func(t *testing.T, r *run) {
			second := newPending(t, h, 2)
			secondToken, err := second.Token(testAccount)
			if err != nil {
				t.Fatal(err)
			}
			r.stored = storedInvite(t, second, admin, joinEntry(t, secondToken, r.agent))
		}},
		{name: "this invite signed by a key outside the admins", agent: "ed25519", want: sshsig.ErrUntrustedKey, edit: func(t *testing.T, r *run) {
			r.stored = storedInvite(t, r.p, other, joinEntry(t, r.tok, r.agent))
		}},
		{name: "no join", agent: "ed25519", want: ErrNoJoin, edit: func(t *testing.T, r *run) { r.stored = storedInvite(t, r.p, admin, nil) }},
		{name: "a join with 1 signature", agent: "ed25519", want: ErrNoJoin, edit: func(t *testing.T, r *run) {
			entry := joinEntry(t, r.tok, r.agent)
			entry.Sigs = entry.Sigs[:1]
			r.stored = storedInvite(t, r.p, admin, entry)
		}},
		{name: "a join that the coordination service's own key signed in place of the invite key", agent: "ed25519", want: sshsig.ErrUntrustedKey, edit: func(t *testing.T, r *run) {
			doc, err := r.tok.NewJoin(r.agent.PublicKey(), frozen)
			if err != nil {
				t.Fatal(err)
			}
			entry := &commonv1.Entry{Object: doc, Sigs: [][]byte{sign(t, coordinator, doc), sign(t, r.agent, doc)}}
			r.stored = storedInvite(t, r.p, admin, entry)
		}},
		{name: "a join that names another invite ID", agent: "ed25519", want: bundle.ErrScope, edit: func(t *testing.T, r *run) {
			r.stored = storedInvite(t, r.p, admin, handJoin(t, r, func(j *agentdoc.Join) { j.InviteID = strings.Repeat("2f", 16) }))
		}},
		{name: "a join that names another tenant", agent: "ed25519", want: bundle.ErrScope, edit: func(t *testing.T, r *run) {
			r.stored = storedInvite(t, r.p, admin, handJoin(t, r, func(j *agentdoc.Join) { j.Tenant = otherTenant }))
		}},
		{name: "a join whose agent key is the invite key", agent: "ed25519", want: sshsig.ErrDuplicateSigner, edit: func(t *testing.T, r *run) {
			invite, err := r.tok.inviteSigner()
			if err != nil {
				t.Fatal(err)
			}
			doc, err := canon.Encode(agentdoc.Join{AgentKey: keyLine(invite.PublicKey()), InviteID: r.tok.InviteID(), Tenant: tenantID, TS: frozenTS})
			if err != nil {
				t.Fatal(err)
			}
			entry := &commonv1.Entry{Object: doc, Sigs: [][]byte{sign(t, invite, doc), sign(t, invite, doc)}}
			r.stored = storedInvite(t, r.p, admin, entry)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p := newPending(t, h, 1)
			tok, err := p.Token(testAccount)
			if err != nil {
				t.Fatal(err)
			}
			r := &run{p: p, tok: tok, agent: agents[row.agent], at: frozen.Add(time.Minute)}
			row.edit(t, r)
			joined, err := p.Verify(t.Context(), v, []ssh.PublicKey{admin.PublicKey()}, r.stored, r.at)
			if !errors.Is(err, row.want) || (row.want == nil) != (joined != nil) {
				t.Fatalf("got %v and %v, want %v", joined, err, row.want)
			}
			if row.want != nil {
				return
			}
			text, err := tok.Encode()
			if err != nil {
				t.Fatal(err)
			}
			carried, err := DecodeToken(text)
			if err != nil {
				t.Fatal(err)
			}
			code, err := carried.Code(r.agent.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			m, err := joined.Match(code, r.at)
			if err != nil {
				t.Fatalf("the code that the machine shows was refused: %v", err)
			}
			if m.Agent() != agentName || m.InviteID() != p.inviteID || m.Key() == nil || !bytes.Equal(m.Key().Marshal(), r.agent.PublicKey().Marshal()) {
				t.Errorf("the approval is for %q %q and a key that is not the agent's, want %q and the agent's key", m.Agent(), m.InviteID(), agentName)
			}
		})
	}
}

func TestAWrongPairingCodeForgetsTheSecretSoNoCodeIsTriedTwice(t *testing.T) {
	const rightCode = "7HTC2V2F"
	exampleKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJBz8g7VLfCGYsRWPew5e59PHeU5aXZSom0cXvU6lR24"))
	if err != nil {
		t.Fatal(err)
	}
	h := headOf(t, newVerifier(t), edSigner(t, 3), tenantID)
	for _, row := range []struct {
		name  string
		typed []string
		at    time.Time
		want  []error
	}{
		{"the right code", []string{rightCode}, frozen, []error{nil}},
		{"the right code in lower case", []string{"7htc2v2f"}, frozen, []error{nil}},
		{"the right code with white space around it", []string{" 7HTC2V2F\n"}, frozen, []error{nil}},
		{"a wrong code, then the right one", []string{"AAAAAAAA", rightCode}, frozen, []error{ErrMismatch, ErrForgotten}},
		{"a code with a space inside", []string{"7HTC 2V2F", rightCode}, frozen, []error{ErrMismatch, ErrForgotten}},
		{"an empty line, then the right code", []string{"", rightCode}, frozen, []error{ErrMismatch, ErrForgotten}},
		{"the right code at expires", []string{rightCode}, frozen.Add(InviteLife), []error{ErrExpired}},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := newPending(t, h, 1)
			j := &Joined{pending: p, key: exampleKey}
			for i, typed := range row.typed {
				m, err := j.Match(typed, row.at)
				if !errors.Is(err, row.want[i]) || (row.want[i] == nil) != (m.Key() != nil) {
					t.Fatalf("typed %q (#%d): got %v and %v, want %v", typed, i+1, m, err, row.want[i])
				}
			}
		})
	}
}
