package publish

import (
	"fmt"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/names"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestAKeepThatFailedLeavesEachJudgedHostUnableToBeChecked(t *testing.T) {
	t.Parallel()
	rc := &recordsCheck{judged: map[string]bool{"web1": true}, keepFailed: true}
	lines := []ServerLine{{Name: "web1"}, {Name: "web2"}}
	rc.unkept(lines)
	if !slices.ContainsFunc(lines[0].Info, func(s string) bool { return s == "its records can't be checked, because "+cantKeep }) || len(lines[1].Info) != 0 {
		t.Errorf("the info of web1 is %q and of web2 %q, want web1 unable to be checked and nothing of web2", lines[0].Info, lines[1].Info)
	}
}

func TestTheIntakeKeepsWhatEachListedCopyAddsToAKeptRecord(t *testing.T) {
	t.Parallel()
	a, _ := ed25519Signer(t)
	b, _ := ed25519Signer(t)
	more := make([]ssh.Signer, sshsig.MaxSignatures)
	for i := range more {
		more[i], _ = ed25519Signer(t)
	}
	roleKeys := make([]ssh.PublicKey, 0, 2+len(more))
	for _, k := range append([]ssh.Signer{a, b}, more...) {
		roleKeys = append(roleKeys, k.PublicKey())
	}
	role := func(string) []ssh.PublicKey { return roleKeys }
	tests := []struct {
		name    string
		stub    bool
		posted  bool
		hosts   []string
		signers []ssh.Signer
		again   []ssh.Signer
		head    []ssh.PublicKey
		keeps   []ssh.PublicKey
	}{
		{name: "a stub signed by A and B that a copy signed only by A lists again, under a head that drops A", stub: true,
			hosts: worldServers, signers: []ssh.Signer{a, b}, again: []ssh.Signer{a}, head: []ssh.PublicKey{b.PublicKey()}, keeps: []ssh.PublicKey{b.PublicKey()}},
		{name: "a post that a pass judged for no host lists signed by A", posted: true,
			signers: []ssh.Signer{a}, head: []ssh.PublicKey{a.PublicKey(), b.PublicKey()}, keeps: []ssh.PublicKey{a.PublicKey()}},
		{name: "a record signed by A, which the head drops, and then by B and 16 more keys of its role, each its own copy",
			hosts: worldServers, signers: []ssh.Signer{a}, again: append([]ssh.Signer{b}, more...), head: roleKeys[1:],
			keeps: roleKeys[1 : 1+sshsig.MaxSignatures]},
	}
	v := signertest.JudgeVerifier(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			set, err := kept.Load(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if tc.stub {
				fillUntilFull(set, func(i int) kept.Record {
					obj := fmt.Appendf(nil, "web2's record %d", i)
					return kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeServerPrefix + "web2", Namespace: bundle.NamespaceRevokeAgent, Keys: []string{lineOf(a.PublicKey())}, Object: obj}
				})
			}
			first := agentRecord(t, "", tc.signers...)
			id := bundle.RecordID(first.GetObject())
			if tc.posted && !set.Put(kept.Record{ID: id, Scope: names.ScopeTenant, Posted: true, Namespace: bundle.NamespaceRevokeAgent, Object: first.GetObject()}, worldServers) {
				t.Fatal("the set did not keep the post whole")
			}
			in := newKeptIntake(set, v, tenant, worldServers, keysOfHead(tc.head), nil)
			copies := []*commonv1.Entry{first}
			for _, signer := range tc.again {
				copies = append(copies, copyIn(t, first, bundle.NamespaceRevokeAgent, signer))
			}
			for i, e := range copies {
				if _, credited, err := in.take(t.Context(), e, role, tc.hosts); err != nil || !credited {
					t.Fatalf("take of copy %d = %v, credited %v, want it credited", i, err, credited)
				}
			}
			if got, ok := set.Get(id); !ok || got.Whole() == tc.stub {
				t.Fatalf("the set keeps the record as %+v, kept %v, want it kept as a stub %v", got, ok, tc.stub)
			}
			set.Retain(worldServers, keysOfHead(tc.head))
			got, ok := set.Get(id)
			if !ok || !slices.EqualFunc(got.Keys, tc.keeps, names.LineIsKey) {
				t.Errorf("after the head the set keeps the record with the keys %q, kept %v, want %d keys of the head", got.Keys, ok, len(tc.keeps))
			}
			if err := kept.Save(t.TempDir(), set); err != nil {
				t.Errorf("the set does not save: %v", err)
			}
		})
	}
}

type keysOfHead []ssh.PublicKey

func (h keysOfHead) Signs(_, line string) bool {
	return slices.ContainsFunc(h, func(k ssh.PublicKey) bool { return names.LineIsKey(line, k) })
}

func (h keysOfHead) HasRole(string) bool { return len(h) > 0 }
