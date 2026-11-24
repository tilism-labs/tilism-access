package policydoc

import (
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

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
	next.ReadKeys = NewList(ReadKey{Key: keyN(4), Device: "desk", SealKey: sealKeyN(2)})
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
		{"read_keys", func(d *Doc) { d.ReadKeys = NewList[ReadKey]() }, "agent " + authorized(signerN(4).PublicKey())},
		{"narrowing_key", func(d *Doc) { d.NarrowingKey = keyN(40) }, "narrowing " + authorized(signerN(7).PublicKey())},
		{"a read key that becomes an admin key", func(d *Doc) {
			d.ReadKeys = NewList[ReadKey]()
			d.AdminKeys = NewList(d.AdminKeys.At(0), d.AdminKeys.At(1), d.AdminKeys.At(2), AdminKey{Key: keyN(4), Label: "tablet", Kind: "software"})
		}, "agent " + authorized(signerN(4).PublicKey())},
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

func TestCarryForReadsTheTenantAndEachPoliciesThreshold(t *testing.T) {
	head, next := baseDoc(), baseDoc()
	next.AdminKeys, next.AdminThreshold = NewList(head.AdminKeys.At(0)), 1
	got := CarryFor(head, next)
	if got.Tenant != tenantA || got.HeadKeys.AdminThreshold != 2 || got.NextKeys.AdminThreshold != 1 || len(got.Dropped) != 2 {
		t.Errorf("CarryFor = tenant %q, thresholds %d and %d, %d dropped keys; want tenant %q, 2 and 1, 2 dropped keys",
			got.Tenant, got.HeadKeys.AdminThreshold, got.NextKeys.AdminThreshold, len(got.Dropped), tenantA)
	}
}
