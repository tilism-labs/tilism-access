package publish

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var errRetireScope = errors.New("a retire is posted for the whole tenant only")

var errRetireNotConfirmed = errors.New("the retire was not signed, because you answered no")

// confirmRetire asks the owner, for a signer that can't show what a retire ends, before [gate.Gate.SignRecord] signs msg, and
// returns nil only on a yes. A run without a terminal has nobody to ask, so it signs nothing.
func (p Publisher) confirmRetire(msg []byte, named [][]byte) error {
	if err := p.needTerminal("signing a retire that your signer can't show you", "tilism key review"); err != nil {
		return err
	}
	text, err := describeRetireRecord(msg, named)
	if err != nil {
		return err
	}
	say(p.Admin.Err, "%s\n", text)
	switch yes, err := p.Admin.Confirm(bufio.NewReader(p.Admin.In), "Sign this retire?"); {
	case err != nil:
		return err
	case !yes:
		return errRetireNotConfirmed
	}
	return nil
}

// retireTarget is a record that an owner record retires, as the coordination service served it, and the scope of the owner
// record that retires it. A retire acts on the servers where its scope and its target's meet, so the caller picks the
// scope.
type retireTarget struct {
	Scope string
	Raw   []byte
}

// retireGroup is the retires of 1 owner record: its scope, the IDs that it names in ascending order, and the canonical
// bytes of those records in the same order.
type retireGroup struct {
	scope string
	ids   []string
	named [][]byte
}

// retireGroups splits targets into groups of 1 owner record each, a scope at a time in scope order, packed by
// [bundle.PackRetires] up to the 256 records and 16,777,216 bytes that `sign-record` takes. It refuses with
// [bundle.ErrInvalid] a record of more than 65,536 bytes and with [bundle.ErrDuplicateID] 2 targets of 1 scope that are 1
// record.
func retireGroups(targets []retireTarget) ([]retireGroup, error) {
	byScope := map[string][]retireTarget{}
	for _, t := range targets {
		byScope[t.Scope] = append(byScope[t.Scope], t)
	}
	var groups []retireGroup
	for _, scope := range slices.Sorted(maps.Keys(byScope)) {
		raws := map[string][]byte{}
		sizes := make([]bundle.RetireTarget, len(byScope[scope]))
		for i, t := range byScope[scope] {
			id := bundle.RecordID(t.Raw)
			raws[id], sizes[i] = t.Raw, bundle.RetireTarget{ID: id, Bytes: len(t.Raw)}
		}
		packed, err := bundle.PackRetires(sizes)
		if err != nil {
			return nil, fmt.Errorf("the retires for scope %s can't be packed: %w", scope, err)
		}
		for _, ids := range packed {
			g := retireGroup{scope: scope, ids: ids, named: make([][]byte, len(ids))}
			for i, id := range ids {
				g.named[i] = raws[id]
			}
			groups = append(groups, g)
		}
	}
	return groups, nil
}

// postRetires signs and posts 1 owner record per group of [retireGroups], each before the next is signed, and returns the IDs
// that the service stored, in post order, beside the error that stopped it. A signer that can't show what a retire ends has
// [Publisher.confirmRetire] ask the owner first. A scope other than the whole tenant is refused with [errRetireScope] up
// front, because [revocation.signed] would drop it after the owner approved and touched the key.
func (r revocation) postRetires(ctx context.Context, targets []retireTarget) (stored []string, err error) {
	groups, err := retireGroups(targets)
	if err != nil {
		return nil, fmt.Errorf("nothing was signed: %w", err)
	}
	for _, g := range groups {
		if g.scope != names.ScopeTenant {
			return nil, fmt.Errorf("nothing was signed: %w: %q", errRetireScope, g.scope)
		}
	}
	now := r.p.Admin.Now()
	doc := r.head.Doc()
	for _, g := range groups {
		rev := bundle.Revocation{Tenant: doc.Tenant, Role: "owner", Scope: g.scope, TS: uint64(now.Unix()), Retire: bundle.NewList(g.ids...)} //nolint:gosec // G115: the clock is after 1970
		rec, err := r.signed(ctx, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, r.signAsOwner(ctx, g.named))
		if err != nil {
			return stored, err
		}
		if err := r.post(ctx, rec); err != nil {
			return stored, err
		}
		stored = append(stored, bundle.RecordID(rec.entry.GetObject()))
	}
	return stored, nil
}
