package signer

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func tiePolicy(t *testing.T) policydoc.Doc {
	t.Helper()
	d := policyDoc(t, tenantA, 2)
	d.AdminKeys = canon.NewList(
		policydoc.AdminKey{Key: keyLine(t, 1), Label: "laptop", Kind: "software"},
		policydoc.AdminKey{Key: keyLine(t, 2), Label: "phone", Kind: "recovery"})
	d.AdminThreshold = 2
	d.ReadKeys = canon.NewList(policydoc.ReadKey{Key: keyLine(t, 3), Device: "laptop"})
	d.RoutineCA, d.RoutineCAOperator = keyLine(t, 4), names.OperatorCustomer
	d.NarrowingKey = keyLine(t, 5)
	d.SyncKeys, d.RoutineSyncHours = canon.NewList(keyLine(t, 6)), 24
	d.BreakGlass = canon.NewList(keyLine(t, 7))
	return d
}

func tieGrants(t *testing.T) bundle.Grants {
	t.Helper()
	d := tiePolicy(t)
	return bundle.Grants{
		Tenant: d.Tenant, Server: "s1", Expires: d.Expires,
		AdminKeys: canon.NewList(keyLine(t, 2), keyLine(t, 1)), AdminThreshold: d.AdminThreshold, RecoveryKeys: canon.NewList(keyLine(t, 2)),
		ReadKeys:  canon.NewList(keyLine(t, 3)),
		RoutineCA: d.RoutineCA, RoutineCAOperator: d.RoutineCAOperator,
		NarrowingKey: d.NarrowingKey,
		SyncKeys:     canon.NewList(keyLine(t, 6)), RoutineSyncHours: d.RoutineSyncHours,
		BreakGlass: canon.NewList(keyLine(t, 7)),
	}
}

func TestTheBundleTieHoldsEachFieldOfTheGrantsToThePolicys(t *testing.T) {
	for _, row := range []struct {
		name   string
		field  string
		change func(t *testing.T, g *bundle.Grants)
	}{
		{name: "a tied bundle, whose lists come in another order than the policy's"},
		{name: "another tenant", field: "tenant", change: func(_ *testing.T, g *bundle.Grants) { g.Tenant = tenantB }},
		{name: "a server that the policy does not have", field: "s9", change: func(_ *testing.T, g *bundle.Grants) { g.Server = "s9" }},
		{name: "an admin key more", field: "admin_keys", change: func(t *testing.T, g *bundle.Grants) {
			g.AdminKeys = canon.NewList(keyLine(t, 1), keyLine(t, 2), keyLine(t, 8))
		}},
		{name: "a lower admin threshold", field: "admin_threshold", change: func(_ *testing.T, g *bundle.Grants) { g.AdminThreshold = 1 }},
		{name: "no recovery key, when the policy designates one", field: "recovery_keys", change: func(_ *testing.T, g *bundle.Grants) { g.RecoveryKeys = canon.List[string]{} }},
		{name: "a tied bundle whose recovery key carries another comment, since keys tie by wire form", change: func(t *testing.T, g *bundle.Grants) {
			g.RecoveryKeys = canon.NewList(keyLine(t, 2) + " another-comment")
		}},
		{name: "a read key that the policy does not name", field: "read_keys", change: func(t *testing.T, g *bundle.Grants) { g.ReadKeys = canon.NewList(keyLine(t, 8)) }},
		{name: "another routine CA", field: "routine_ca", change: func(t *testing.T, g *bundle.Grants) { g.RoutineCA = keyLine(t, 8) }},
		{name: "a routine CA run by the vendor", field: "routine_ca_operator", change: func(_ *testing.T, g *bundle.Grants) { g.RoutineCAOperator = "" }},
		{name: "another narrowing key", field: "narrowing_key", change: func(t *testing.T, g *bundle.Grants) { g.NarrowingKey = keyLine(t, 8) }},
		{name: "another sync key", field: "sync_keys", change: func(t *testing.T, g *bundle.Grants) { g.SyncKeys = canon.NewList(keyLine(t, 8)) }},
		{name: "other routine sync hours", field: "routine_sync_hours", change: func(_ *testing.T, g *bundle.Grants) { g.RoutineSyncHours = 0 }},
		{name: "a break glass key more", field: "break_glass", change: func(t *testing.T, g *bundle.Grants) { g.BreakGlass = canon.NewList(keyLine(t, 7), keyLine(t, 8)) }},
		{name: "another expiry", field: "expires", change: func(_ *testing.T, g *bundle.Grants) { g.Expires++ }},
	} {
		t.Run(row.name, func(t *testing.T) {
			g := tieGrants(t)
			if row.change != nil {
				row.change(t, &g)
			}
			err := CheckBundleTie(tiePolicy(t), g)
			if row.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrShape) || !strings.Contains(err.Error(), row.field) {
				t.Errorf("got %v, want %v that names %q", err, ErrShape, row.field)
			}
		})
	}
}
