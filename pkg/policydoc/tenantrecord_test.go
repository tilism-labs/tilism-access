package policydoc

import (
	"errors"
	"fmt"
	"iter"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func bundleEntries[V any](pairs ...bundle.Entry[V]) bundle.Entries[V] {
	e, err := bundle.NewEntries(pairs...)
	if err != nil {
		panic(err)
	}
	return e
}

func equivalentPolicy(narrowing string) (Doc, bundle.Grants) {
	doc := Doc{
		Tenant:         tenantA,
		AdminKeys:      NewList(AdminKey{Key: keyN(1)}, AdminKey{Key: keyN(2)}, AdminKey{Key: keyN(3)}),
		AdminThreshold: 2,
		ReadKeys:       NewList(ReadKey{Key: p384N(4)}),
		RoutineCA:      keyN(5),
		NarrowingKey:   narrowing,
		BreakGlass:     NewList(keyN(9)),
		Agents:         ents(Entry[Agent]{Name: "agent-m", Value: Agent{Key: keyN(10)}}),
		Delegations: ents(Entry[Delegation]{Name: "ops", Value: Delegation{
			Keys: NewList(keyN(12), keyN(13)), Quorum: 2, Scope: Scope{Kinds: NewList("cert")},
		}}),
	}
	grants := bundle.Grants{
		Tenant:         tenantA,
		Server:         "s1",
		AdminKeys:      bundle.NewList(keyN(1), keyN(2), keyN(3)),
		AdminThreshold: 2,
		ReadKeys:       bundle.NewList(p384N(4)),
		RoutineCA:      keyN(5),
		NarrowingKey:   narrowing,
		BreakGlass:     bundle.NewList(keyN(9)),
		Agents:         bundleEntries(bundle.Entry[bundle.Agent]{Name: "agent-m", Value: bundle.Agent{Keys: bundle.NewList(keyN(10))}}),
		Delegations: bundleEntries(bundle.Entry[bundle.Delegation]{Name: "ops", Value: bundle.Delegation{
			Keys: bundle.NewList(keyN(12), keyN(13)), Quorum: 2, Scope: bundle.DelegationScope{Kinds: bundle.NewList("cert")},
		}}),
	}
	return doc, grants
}

func TestPolicyRecordChecksJudgeAsAHostOfTheSameKeysDoes(t *testing.T) {
	for _, row := range []struct {
		name      string
		narrowing string
		namespace string
		role      string
		target    bundle.Target
		signer    ssh.Signer
		want      error
		refused   bool
	}{
		{"an owner record under an admin key", keyN(7), bundle.NamespaceRevokeOwner, "owner", bundle.Target{Key: keyN(20)}, signerN(1), nil, false},
		{"an owner record that touches admin access, under 1 of 2 admin keys", keyN(7), bundle.NamespaceRevokeOwner, "owner", bundle.Target{CA: keyN(1), Serial: 1}, signerN(1), nil, true},
		{"an agent record under a read key", keyN(7), bundle.NamespaceRevokeAgent, "agent", bundle.Target{Key: keyN(10)}, p384SignerN(4), nil, false},
		{"a narrowing record under the narrowing key", keyN(7), bundle.NamespaceRevokeNarrowing, "narrowing", bundle.Target{CA: keyN(5), ID: "x"}, signerN(7), nil, false},
		{"a delegated record under a key of a delegation that signs certificates", keyN(7), bundle.NamespaceRevokeDelegated, "delegated:ops", bundle.Target{CA: keyN(12), ID: "x"}, signerN(12), nil, false},
		{"a narrowing record when the policy has no narrowing key", "", bundle.NamespaceRevokeNarrowing, "narrowing", bundle.Target{CA: keyN(5), ID: "x"}, signerN(7), bundle.ErrScope, false},
		{"an agent record that names a key that is no agent's", keyN(7), bundle.NamespaceRevokeAgent, "agent", bundle.Target{Key: keyN(20)}, p384SignerN(4), bundle.ErrScope, false},
		{"an agent record under a key that is no read key", keyN(7), bundle.NamespaceRevokeAgent, "agent", bundle.Target{Key: keyN(10)}, signerN(5), bundle.ErrQuorum, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			doc, grants := equivalentPolicy(row.narrowing)
			rev := bundle.Revocation{Tenant: doc.Tenant, Role: row.role, Scope: "tenant", TS: 1, Add: bundle.NewList(row.target)}
			raw, err := canon.Encode(&rev)
			if err != nil {
				t.Fatal(err)
			}
			v := verified(t, row.namespace, raw, []ssh.PublicKey{row.signer.PublicKey()}, row.signer)
			p, err := bundle.Parse(v)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			got, gotErr := CheckTenantRecord(doc, p)
			var held iter.Seq2[bundle.Stored, error] = func(func(bundle.Stored, error) bool) {}
			out, err := bundle.AdmitFrom(grants, held, []bundle.Parsed{p}, time.Unix(1_700_000_000, 0), nil)
			if err != nil {
				t.Fatalf("AdmitFrom: %v", err)
			}
			want, wantErr := out[0].Record, out[0].Err
			if (gotErr == nil) != (wantErr == nil) || gotErr != nil && gotErr.Error() != wantErr.Error() {
				t.Errorf("CheckTenantRecord error = %v; AdmitFrom error = %v", gotErr, wantErr)
			}
			if got.Refused() != want.Refused() {
				t.Errorf("CheckTenantRecord refused = %v; AdmitFrom refused = %v", got.Refused(), want.Refused())
			}
			if !errors.Is(gotErr, row.want) || (gotErr == nil) != (row.want == nil) || got.Refused() != row.refused {
				t.Errorf("CheckTenantRecord = %v, refused %v; want %v, refused %v", gotErr, got.Refused(), row.want, row.refused)
			}
			live, liveErr := CheckPolicyRecord(doc, p)
			kept := bundle.Stored{ID: bundle.RecordID(raw), Namespace: row.namespace, Signers: p.Keys(), Load: func() ([]byte, error) { return raw, nil }}
			stored, storedErr := CheckStoredRecord(doc, kept)
			if fmt.Sprint(storedErr) != fmt.Sprint(liveErr) || !reflect.DeepEqual(stored, live) {
				t.Errorf("CheckStoredRecord = %+v, %v; CheckPolicyRecord = %+v, %v", stored, storedErr, live, liveErr)
			}
			fp, err := bundle.FootprintOf(rev)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := Bases(doc).Of(fp), bundle.NewBases(grants).Of(fp); got != want {
				t.Errorf("Bases basis = %s; the host's NewBases basis = %s", got, want)
			}
		})
	}
}

func TestSignersOfRoleAreTheRolesKeysAmongTheSignersInBlobOrder(t *testing.T) {
	d := baseDoc()
	d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "phone", SealKey: sealKeyN(1)}, ReadKey{Key: p384N(14), Device: "desk", SealKey: sealKeyN(2)})
	keys := func(ns ...int) []ssh.PublicKey {
		out := make([]ssh.PublicKey, 0, len(ns))
		for _, n := range ns {
			if n == 4 || n == 14 {
				out = append(out, p384SignerN(n).PublicKey())
				continue
			}
			out = append(out, signerN(n).PublicKey())
		}
		return out
	}
	inBlobOrder := func(ns ...int) []string {
		var out []string
		for _, k := range keys(ns...) {
			out = append(out, string(k.Marshal()))
		}
		slices.Sort(out)
		return out
	}
	for _, row := range []struct {
		name    string
		role    string
		signers []ssh.PublicKey
		want    []string
	}{
		{"read keys given in both orders, 1 twice, beside an admin key", "agent", keys(14, 4, 1, 14), inBlobOrder(4, 14)},
		{"the keys of a delegation, beside a read key", bundle.DelegatedRole("ops"), keys(13, 4, 12), inBlobOrder(12, 13)},
		{"a delegation that d lacks", bundle.DelegatedRole("gone"), keys(12, 13), nil},
		{"no signer of the role", "owner", keys(4, 14), nil},
		{"a nil key beside a read key", "agent", append(keys(4), nil), inBlobOrder(4)},
	} {
		t.Run(row.name, func(t *testing.T) {
			var got []string
			for _, k := range SignersOfRole(d, row.role, row.signers) {
				got = append(got, string(k.Marshal()))
			}
			if !slices.Equal(got, row.want) {
				t.Errorf("SignersOfRole(%s) = %d keys %x; want %d keys %x", row.role, len(got), got, len(row.want), row.want)
			}
			if n := bundle.RoleSigners(roleKeys(d), row.role, row.signers); len(got) != n {
				t.Errorf("SignersOfRole(%s) has %d keys, and bundle.RoleSigners counts %d", row.role, len(got), n)
			}
		})
	}
}
