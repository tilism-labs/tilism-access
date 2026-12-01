package agentdoc

import (
	"bytes"
	"cmp"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestVerifyInviteAcceptsOnlyAnAdminsSignatureInItsNamespaceForItsTenant(t *testing.T) {
	v := newVerifier(t)
	inv := exampleInvite(t)
	raw := encode(t, inv)
	for _, row := range []struct {
		name      string
		by        ssh.Signer
		namespace string
		tenant    string
		want      error
	}{
		{"an admin's signature", seededSigner(t, seedAdmin), NamespaceInvite, inv.Tenant, nil},
		{"a signature by a key that is no admin", seededSigner(t, seedOther), NamespaceInvite, inv.Tenant, sshsig.ErrUntrustedKey},
		{"a signature in the join's namespace", seededSigner(t, seedAdmin), NamespaceJoin, inv.Tenant, sshsig.ErrNamespace},
		{"an invite for another tenant", seededSigner(t, seedAdmin), NamespaceInvite, "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", bundle.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			sig, err := sshsig.Sign(row.by, row.namespace, raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyInvite(t.Context(), v, []ssh.PublicKey{seededSigner(t, seedAdmin).PublicKey()}, row.tenant, raw, sig)
			if !errors.Is(err, row.want) {
				t.Errorf("got %+v and %v, want %v", got, err, row.want)
			}
			if inv, ok := got.Invite(); row.want == nil && (!ok || !bytes.Equal(encode(t, inv), raw)) {
				t.Errorf("the verified invite is %+v and %v, and its bytes are not the payload's", inv, ok)
			}
		})
	}
}

func verifiedInvite(t testing.TB, v sigdoc.Verifier, inv Invite) VerifiedInvite {
	t.Helper()
	raw := encode(t, inv)
	sig, err := sshsig.Sign(seededSigner(t, seedAdmin), NamespaceInvite, raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyInvite(t.Context(), v, []ssh.PublicKey{seededSigner(t, seedAdmin).PublicKey()}, inv.Tenant, raw, sig)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestVerifyJoinNeedsTheStoredInvitesKeyAndTheAgentKeysSignatureOverTheStoredInvitesTenantAndID(t *testing.T) {
	v := newVerifier(t)
	inv := exampleInvite(t)
	verified := verifiedInvite(t, v, inv)
	invite, agent, other := seededSigner(t, seedInvite), agentSigner(t), seededSigner(t, seedOther)
	for _, row := range []struct {
		name      string
		edit      func(*Join)
		by        []ssh.Signer
		namespace string
		want      error
	}{
		{name: "both signatures", by: []ssh.Signer{invite, agent}},
		{name: "both signatures in the other order", by: []ssh.Signer{agent, invite}},
		{name: "a signature by another key in the agent key's place", by: []ssh.Signer{invite, other}, want: sshsig.ErrQuorum},
		{name: "a signature by another key in the invite key's place", by: []ssh.Signer{other, agent}, want: sshsig.ErrUntrustedKey},
		{
			name: "an agent_key that is the invite key", edit: func(j *Join) { j.AgentKey = inv.InviteKey },
			by: []ssh.Signer{invite, other}, want: sshsig.ErrQuorum,
		},
		{name: "both signatures in the invite's namespace", by: []ssh.Signer{invite, agent}, namespace: NamespaceInvite, want: sshsig.ErrNamespace},
		{name: "a join for another tenant", edit: func(j *Join) { j.Tenant = "1b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77" }, by: []ssh.Signer{invite, agent}, want: bundle.ErrScope},
		{name: "a join for another invite", edit: func(j *Join) { j.InviteID = j.InviteID[:31] + "0" }, by: []ssh.Signer{invite, agent}, want: bundle.ErrScope},
	} {
		t.Run(row.name, func(t *testing.T) {
			join := baseJoin(t)
			if row.edit != nil {
				row.edit(&join)
			}
			raw := encode(t, join)
			namespace := cmp.Or(row.namespace, NamespaceJoin)
			var sigs [][]byte
			for _, s := range row.by {
				sig, err := sshsig.Sign(s, namespace, raw)
				if err != nil {
					t.Fatal(err)
				}
				sigs = append(sigs, sig)
			}
			got, err := VerifyJoin(t.Context(), v, verified, raw, sigs)
			if !errors.Is(err, row.want) || (row.want == nil && got != join) {
				t.Errorf("got %+v and %v, want %v", got, err, row.want)
			}
		})
	}
}

func TestVerifyInviteAndVerifyJoinRefuseAPayloadOverTheirCapBeforeAskingTheVerifier(t *testing.T) {
	key := agentSigner(t).PublicKey()
	_, err := VerifyInvite(t.Context(), refuseAll{t}, []ssh.PublicKey{key}, baseAsk().Tenant, make([]byte, MaxInvite+1), []byte("sig"))
	if !errors.Is(err, bundle.ErrLimit) {
		t.Errorf("an invite: got %v, want %v", err, bundle.ErrLimit)
	}
	_, err = VerifyJoin(t.Context(), refuseAll{t}, VerifiedInvite{doc: baseInvite(t)}, make([]byte, MaxJoin+1), [][]byte{[]byte("sig")})
	if !errors.Is(err, bundle.ErrLimit) {
		t.Errorf("a join: got %v, want %v", err, bundle.ErrLimit)
	}
}
