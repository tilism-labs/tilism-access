package policydoc

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var policyNow = time.Unix(1_700_000_000, 0)

func signedRecord(t *testing.T, rev bundle.Revocation) bundle.Parsed {
	t.Helper()
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatal(err)
	}
	p, err := bundle.Parse(verified(t, bundle.NamespaceRevokeOwner, raw, []ssh.PublicKey{signerN(1).PublicKey()}, signerN(1)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func ownerRecord(scope string, add ...bundle.Target) bundle.Revocation {
	return bundle.Revocation{Tenant: tenantA, Role: "owner", Scope: scope, TS: 1, Add: bundle.NewList(add...)}
}

func TestRevokeByThePolicyRevokesWhatAHostOfThatServerRevokes(t *testing.T) {
	doc, grants := equivalentPolicy(keyN(7))
	var recs []bundle.Record
	for _, rev := range []bundle.Revocation{
		ownerRecord("tenant",
			bundle.Target{Key: keyN(10)}, bundle.Target{CA: keyN(5), ID: "agent-m"},
			bundle.Target{CA: keyN(5), Principal: "logs@s2"}, bundle.Target{CA: keyN(5), Principal: "logs@s2", Command: "/bin/a"}),
		ownerRecord("server:s1", bundle.Target{CA: keyN(5), Serial: 77}),
	} {
		rec, err := CheckPolicyRecord(doc, signedRecord(t, rev))
		if err != nil {
			t.Fatalf("CheckPolicyRecord: %v", err)
		}
		recs = append(recs, rec)
	}
	for _, server := range []string{"s1", "s2"} {
		t.Run(server, func(t *testing.T) {
			got := Revoke(doc, server, recs, policyNow)
			host := grants
			host.Server = server
			if want := bundle.Revoke(host, recs, policyNow); !reflect.DeepEqual(got, want) {
				t.Errorf("Revoke = %+v; a host's bundle.Revoke = %+v", got, want)
			}
			if len(got.Skipped()) > 0 || len(got.Keys()) == 0 || len(got.IDs()) == 0 {
				t.Errorf("Revoke = %+v; want the tenant record's entries and none skipped", got)
			}
			if counted := len(got.Serials()) > 0; counted != (server == "s1") {
				t.Errorf("the record for s1 counts on %s: %v", server, counted)
			}
		})
	}
}

func TestRecordKeysGivesTheRoleKeysOfARevocationNamespaceOnly(t *testing.T) {
	doc, _ := equivalentPolicy(keyN(7))
	for _, row := range []struct {
		namespace string
		want      []ssh.PublicKey
		ok        bool
	}{
		{bundle.NamespaceRevokeAgent, []ssh.PublicKey{p384SignerN(4).PublicKey()}, true},
		{bundle.NamespaceGrants, nil, false},
	} {
		t.Run(row.namespace, func(t *testing.T) {
			got, ok := RecordKeys(doc, row.namespace)
			same := slices.EqualFunc(got, row.want, func(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) })
			if ok != row.ok || !same {
				t.Errorf("RecordKeys = %d keys, %v; want %d, %v", len(got), ok, len(row.want), row.ok)
			}
		})
	}
}
