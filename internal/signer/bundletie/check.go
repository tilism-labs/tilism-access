// Package bundletie holds a grants document to be the policy's. It is a leaf, so that the host can link the check
// without linking internal/signer, whose exec and sk signers need packages that a root binary may not link.
package bundletie

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrShape is a document that is not what the policy says it is. internal/signer's ErrShape is this value, so that 1
// [errors.Is] matches a refusal from either package.
var ErrShape = errors.New("signer: the documents are not what this batch signs")

// CheckOfPolicy holds a document, named what in the error, to be of the policy's tenant and for one of the policy's
// servers, and refuses it with [ErrShape] otherwise.
func CheckOfPolicy(doc policydoc.Doc, what, tenant, server string) error {
	if tenant != doc.Tenant {
		return fmt.Errorf("%w: %s is of tenant %q, and the policy is of %q", ErrShape, what, tenant, doc.Tenant)
	}
	if _, ok := doc.Hosts.Get(server); !ok {
		return fmt.Errorf("%w: %s is for %q, which is not a server of the policy", ErrShape, what, server)
	}
	return nil
}

// Check holds the grants document g to be the policy's: its tenant, its server and every field that the compile writes into it
// from the policy, so a value that the owner never approved is [ErrShape]. `confirm_by` is not tied, since one that a
// compromised `tilism` sets can only make a host revert a widening that nobody confirms.
func Check(doc policydoc.Doc, g bundle.Grants) error {
	if err := CheckOfPolicy(doc, "a bundle", g.Tenant, g.Server); err != nil {
		return err
	}
	host, _ := doc.Hosts.Get(g.Server)
	if name, bad := firstUntied([]tieField{
		{"admin_keys", sameSet(values(g.AdminKeys), mapValues(doc.AdminKeys, func(k policydoc.AdminKey) string { return k.Key }))},
		{"admin_threshold", g.AdminThreshold == doc.AdminThreshold},
		{"recovery_keys", sameKeys(values(g.RecoveryKeys), doc.RecoveryKeys())},
		{"read_keys", sameSet(values(g.ReadKeys), mapValues(doc.ReadKeys, func(k policydoc.ReadKey) string { return k.Key }))},
		{"routine_ca", g.RoutineCA == doc.RoutineCA},
		{"routine_ca_operator", g.RoutineCAOperator == doc.RoutineCAOperator},
		{"narrowing_key", g.NarrowingKey == doc.NarrowingKey},
		{"sync_keys", sameSet(values(g.SyncKeys), values(doc.SyncKeys))},
		{"routine_sync_hours", g.RoutineSyncHours == doc.RoutineSyncHours},
		{"break_glass", sameSet(values(g.BreakGlass), values(doc.BreakGlass))},
		{"expires", g.Expires == doc.Expires},
		{"root_account", g.RootAccount == host.RootAccount},
		{"break_glass_account", g.BreakGlassAccount == wantBreakGlassAccount(doc, host)},
	}); bad {
		return fmt.Errorf("%w: a bundle's %s is not the policy's", ErrShape, name)
	}
	if err := tieDelegations(doc, g); err != nil {
		return err
	}
	if err := tieRoles(doc, host, g); err != nil {
		return err
	}
	if err := tieAgents(doc, g); err != nil {
		return err
	}
	return tieLines(doc, g)
}
