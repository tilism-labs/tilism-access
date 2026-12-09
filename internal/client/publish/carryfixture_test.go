package publish

import (
	"context"
	"iter"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func signedRecord(t *testing.T, kind bundle.Kind, namespace string, rev bundle.Revocation, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	_, msg, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: msg}
	for _, s := range signers {
		sig, err := sshsig.Sign(s, namespace, msg)
		if err != nil {
			t.Fatal(err)
		}
		e.Sigs = append(e.Sigs, sig)
	}
	return e
}

type carryKeys struct {
	k, mac, phone, read ssh.Signer
	change              bundle.CarryChange
}

func newCarryKeys(t *testing.T) carryKeys {
	t.Helper()
	k, _ := p384Signer(t)
	read, _ := p384Signer(t)
	mac, phone := p256Signer(t), p256Signer(t)
	lines := func(signers []ssh.Signer) bundle.List[string] {
		out := make([]string, len(signers))
		for i, s := range signers {
			out[i] = lineOf(s.PublicKey())
		}
		return bundle.NewList(out...)
	}
	grants := func(admins, reads []ssh.Signer) bundle.Grants {
		return bundle.Grants{Tenant: tenant, AdminThreshold: 1, AdminKeys: lines(admins), ReadKeys: lines(reads)}
	}
	return carryKeys{k: k, mac: mac, phone: phone, read: read, change: bundle.CarryChange{
		Tenant:   tenant,
		Dropped:  []bundle.DroppedKey{{Role: "agent", Key: k.PublicKey()}, {Role: "owner", Key: mac.PublicKey()}},
		HeadKeys: grants([]ssh.Signer{mac, phone}, []ssh.Signer{k, read}),
		NextKeys: grants([]ssh.Signer{phone}, []ssh.Signer{read}),
	}}
}

func agentRecord(t *testing.T, tenantID string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	return agentRecordAbove(t, tenantID, "", signers...)
}

// agentRecordAbove is agentRecord with an ID above highest. It signs only the record that it returns, because under -race a
// signature costs far more than a draft.
func agentRecordAbove(t *testing.T, tenantID, highest string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	for {
		rev := bundle.Revocation{Tenant: cmpTenant(tenantID), Role: "agent", Scope: names.ScopeTenant, TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}
		if _, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeAgent, rev); err != nil {
			t.Fatal(err)
		} else if bundle.RecordID(msg) > highest {
			return signedRecord(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, signers...)
		}
	}
}

func ownerRecordOf(t *testing.T, retire []string, signers ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	rev := bundle.Revocation{
		Tenant: tenant, Role: "owner", Scope: names.ScopeTenant, TS: 1,
		Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)}), Retire: bundle.NewList(retire...),
	}
	return signedRecord(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, signers...)
}

func listOf(records ...*commonv1.Entry) func(context.Context) iter.Seq2[*commonv1.Entry, error] {
	return func(context.Context) iter.Seq2[*commonv1.Entry, error] {
		return func(yield func(*commonv1.Entry, error) bool) {
			for _, e := range records {
				if !yield(e, nil) {
					return
				}
			}
		}
	}
}

func passOver(t *testing.T, v sigdoc.Verifier, change bundle.CarryChange, records ...*commonv1.Entry) (*carryPass, bundle.Plan) {
	t.Helper()
	pass := newCarryPass(v, change)
	if err := pass.run(t.Context(), listOf(records...)); err != nil {
		t.Fatalf("the pass: %v", err)
	}
	plan, unjudged, err := planCarry(bundle.CarryInput{Change: change, Records: pass.records, Clock: time.Unix(1_700_000_000, 0)})
	if err != nil || unjudged != nil {
		t.Fatalf("planCarry = unjudged %v, error %v, want a plan", unjudged, err)
	}
	return pass, plan
}
