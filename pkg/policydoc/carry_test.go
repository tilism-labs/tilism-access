package policydoc

import (
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func droppedLines(dropped []bundle.DroppedKey) []string {
	var out []string
	for _, d := range dropped {
		out = append(out, d.Role+" "+string(ssh.MarshalAuthorizedKey(d.Key)))
	}
	return out
}

func authorized(k ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(k)) }

func TestDroppedSigningKeysDropsAKeyRewrittenAsItsFIDOTwin(t *testing.T) {
	next := baseDoc()
	twin := fidoTwinOf(t, signerN(1).PublicKey())
	next.AdminKeys = NewList(
		AdminKey{Key: authorized(twin), Label: "laptop", Kind: "sk"},
		AdminKey{Key: keyN(2), Label: "phone", Kind: "software"},
		AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"},
	)
	got := droppedLines(DroppedSigningKeys(baseDoc(), next))
	if want := []string{"owner " + authorized(signerN(1).PublicKey())}; !slices.Equal(got, want) {
		t.Errorf("the keys that drop are %q; want %q", got, want)
	}
}

func TestDroppedSigningKeysKeepsAKeyWhoseLabelChanged(t *testing.T) {
	next := baseDoc()
	next.AdminKeys = NewList(
		AdminKey{Key: keyN(1), Label: "desk", Kind: "software"},
		AdminKey{Key: keyN(2), Label: "phone", Kind: "software"},
		AdminKey{Key: keyN(3), Label: "backup-1", Kind: "sk"},
	)
	next.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "desk", SealKey: sealKeyN(2)})
	if got := droppedLines(DroppedSigningKeys(baseDoc(), next)); len(got) != 0 {
		t.Errorf("the keys that drop are %q; want none", got)
	}
}

func TestDroppedSigningKeysNamesTheRoleOfTheFieldThatLostTheKey(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*Doc)
		want string
	}{
		{"admin_keys", func(d *Doc) { d.AdminKeys = NewList(d.AdminKeys.At(0), d.AdminKeys.At(1)) }, "owner " + authorized(signerN(3).PublicKey())},
		{"read_keys", func(d *Doc) { d.ReadKeys = NewList[ReadKey]() }, "agent " + authorized(p384SignerN(4).PublicKey())},
		{"narrowing_key", func(d *Doc) { d.NarrowingKey = keyN(40) }, "narrowing " + authorized(signerN(7).PublicKey())},
		{"a read key that becomes an admin key", func(d *Doc) {
			d.ReadKeys = NewList[ReadKey]()
			d.AdminKeys = NewList(d.AdminKeys.At(0), d.AdminKeys.At(1), d.AdminKeys.At(2), AdminKey{Key: p384N(4), Label: "tablet", Kind: "software"})
		}, "agent " + authorized(p384SignerN(4).PublicKey())},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := baseDoc()
			row.edit(&next)
			if got := droppedLines(DroppedSigningKeys(baseDoc(), next)); !slices.Equal(got, []string{row.want}) {
				t.Errorf("the keys that drop are %q; want %q", got, []string{row.want})
			}
		})
	}
}

func TestDroppedDelegateKeysComparesEachDelegationByEncoding(t *testing.T) {
	ops := func(d *Doc) *Delegation { del, _ := d.Delegations.Get("ops"); return &del }
	withOps := func(d *Doc, del Delegation, more ...Entry[Delegation]) {
		d.Delegations = ents(append([]Entry[Delegation]{{Name: "ops", Value: del}}, more...)...)
	}
	dropped13 := "delegated:ops " + authorized(signerN(13).PublicKey())
	for _, row := range []struct {
		name string
		edit func(*Doc)
		want []string
	}{
		{"a key removed from a delegation", func(d *Doc) {
			del := *ops(d)
			del.Keys, del.Quorum = NewList(keyN(12)), 1
			withOps(d, del)
		}, []string{dropped13}},
		{"a delegation that next removes", func(d *Doc) { d.Delegations = ents[Delegation]() },
			[]string{"delegated:ops " + authorized(signerN(12).PublicKey()), dropped13}},
		{"a key rewritten as its FIDO twin", func(d *Doc) {
			del := *ops(d)
			del.Keys = NewList(keyN(12), authorized(fidoTwinOf(t, signerN(13).PublicKey())))
			withOps(d, del)
		}, []string{dropped13}},
		{"a key line whose comment changes, which drops nothing", func(d *Doc) {
			del := *ops(d)
			del.Keys = NewList(keyN(12), keyN(13)+" desk")
			withOps(d, del)
		}, nil},
		{"a key that moves to another delegation", func(d *Doc) {
			del := *ops(d)
			moved := del
			del.Keys, del.Quorum = NewList(keyN(12)), 1
			moved.Keys, moved.Quorum = NewList(keyN(13)), 1
			withOps(d, del, Entry[Delegation]{Name: "web", Value: moved})
		}, []string{dropped13}},
	} {
		t.Run(row.name, func(t *testing.T) {
			next := baseDoc()
			row.edit(&next)
			if got := droppedLines(DroppedDelegateKeys(baseDoc(), next)); !slices.Equal(got, row.want) {
				t.Errorf("the keys that drop are %q; want %q", got, row.want)
			}
		})
	}
}

func TestListDroppedRecordsMarksARecordThatAReadKeyOfNextAlsoSigned(t *testing.T) {
	head, next := baseDoc(), baseDoc()
	next.ReadKeys = NewList(ReadKey{Key: p384N(5), Device: "tablet", SealKey: sealKeyN(3)})
	var dropped []bundle.DroppedKey
	for _, d := range DroppedSigningKeys(head, next) {
		if d.Role == "agent" {
			dropped = append(dropped, d)
		}
	}
	signedBy := func(key int, signers ...int) bundle.Stored {
		var keys []ssh.PublicKey
		for _, n := range signers {
			keys = append(keys, p384SignerN(n).PublicKey())
		}
		rev := bundle.Revocation{Tenant: tenantA, Role: "agent", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyN(key)})}
		return storedRecord(t, bundle.NamespaceRevokeAgent, rev, keys...)
	}
	alone, cosigned := signedBy(10, 4), signedBy(11, 4, 5)
	var listed, marked, skipped []string
	recs := func(yield func(bundle.Stored, error) bool) { _ = yield(alone, nil) && yield(cosigned, nil) }
	err := ListDroppedRecords(next, dropped, recs, time.Unix(1_700_000_000, 0), func(l bundle.ListedRecord) bool {
		listed = append(listed, l.ID)
		if l.Cosigned {
			marked = append(marked, l.ID)
		}
		return true
	}, func(s bundle.SkippedRecord) { skipped = append(skipped, s.ID) })
	if err != nil || !slices.Equal(listed, []string{alone.ID, cosigned.ID}) || !slices.Equal(marked, []string{cosigned.ID}) || skipped != nil {
		t.Errorf("listed %v with %v cosigned, skipped %v, %v; want both listed and only %s, which a read key of next also signed, cosigned", listed, marked, skipped, err, cosigned.ID)
	}
}

func TestRetirementsFromJudgesEachTargetForTheServerItIsGiven(t *testing.T) {
	target := func(scope string, key int) bundle.Stored {
		return storedRecord(t, bundle.NamespaceRevokeAgent, bundle.Revocation{Tenant: tenantA, Role: "agent", Scope: scope, TS: 1, Add: bundle.NewList(bundle.Target{Key: keyN(key)})}, p384SignerN(4).PublicKey())
	}
	retire := func(scope string, of bundle.Stored) bundle.Stored {
		return storedRecord(t, bundle.NamespaceRevokeOwner, bundle.Revocation{Tenant: tenantA, Role: "owner", Scope: scope, TS: 2, Retire: bundle.NewList(of.ID)}, signerN(1).PublicKey(), signerN(2).PublicKey())
	}
	tenantTarget, serverTarget := target("tenant", 10), target("server:s1", 11)
	tenantRetire, serverRetire := retire("tenant", tenantTarget), retire("server:s1", serverTarget)
	recs := func(yield func(bundle.Stored, error) bool) {
		for _, st := range []bundle.Stored{tenantTarget, serverTarget, tenantRetire, serverRetire} {
			if !yield(st, nil) {
				return
			}
		}
	}
	for _, row := range []struct {
		name, server string
		want         []string
	}{
		{"no server judges the records of tenant scope alone", "", []string{tenantTarget.ID}},
		{"a server judges its own records and those of tenant scope", "s1", []string{tenantTarget.ID, serverTarget.ID}},
	} {
		t.Run(row.name, func(t *testing.T) {
			got, err := RetirementsFrom(baseDoc(), row.server, recs)
			var targets []string
			for _, r := range got {
				targets = append(targets, r.Target)
			}
			slices.Sort(row.want)
			if err != nil || !slices.Equal(targets, row.want) {
				t.Errorf("RetirementsFrom(%q) retired %v, %v; want %v", row.server, targets, err, row.want)
			}
		})
	}
}

func TestCarryForReadsTheTenantAndEachPoliciesThreshold(t *testing.T) {
	head, next := baseDoc(), baseDoc()
	next.AdminKeys, next.AdminThreshold = NewList(head.AdminKeys.At(0)), 1
	got := CarryFor(head, next)
	if got.Tenant != tenantA || got.HeadKeys.AdminThreshold != 2 || got.NextKeys.AdminThreshold != 1 || len(got.Dropped) != 2 {
		t.Errorf("CarryFor = tenant %q, thresholds %d and %d, %d dropped keys; want tenant %q, 2 and 1, 2 dropped keys",
			got.Tenant, got.HeadKeys.AdminThreshold, got.NextKeys.AdminThreshold, len(got.Dropped), tenantA)
	}
}

func storedRecord(t *testing.T, ns string, rev bundle.Revocation, signers ...ssh.PublicKey) bundle.Stored {
	t.Helper()
	raw, err := canon.Encode(&rev)
	if err != nil {
		t.Fatal(err)
	}
	return bundle.Stored{ID: bundle.RecordID(raw), Namespace: ns, Signers: signers, Load: func() ([]byte, error) { return raw, nil }}
}
