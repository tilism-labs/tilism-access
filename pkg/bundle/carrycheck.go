package bundle

import (
	"fmt"
	"slices"
)

// CheckCarry checks pairs, the owner records that a `sign-publish` request asks the helper to sign: each must be an owner
// record of the tenant that holds only entries and retires that [PlanCarry] carries on the pair's scope. Refusals are
// [ErrInvalid], [ErrScope] for another tenant's pair, and what [PlanCarry] refuses, such as [ErrLimit]. The caller reads no
// reason from any error.
func CheckCarry(in CarryInput, pairs []Revocation) error {
	if err := checkCarryBounds(len(in.Servers), len(pairs)); err != nil {
		return err
	}
	plan, err := PlanCarry(in)
	if err != nil {
		return err
	}
	if err := checkEntries(plan, in.Records); err != nil {
		return err
	}
	if len(pairs) == 0 {
		return nil
	}
	if in.Change.ThresholdAbove1() {
		return refuse(ErrInvalid, "an admin_threshold above 1 carries no record, and the request holds record pairs")
	}
	carried := indexCarried(plan)
	for i, p := range pairs {
		if err := carried.checkPair(in.Change.Tenant, p); err != nil {
			return fmt.Errorf("pair %d: %w", i, err)
		}
	}
	return nil
}

// checkEntries refuses a record of the request that is neither a listed record of plan nor a record that a retire of a
// listed record names.
func checkEntries(plan Plan, records []Stored) error {
	held := make(map[string]bool, len(plan.Records))
	for _, d := range plan.Records {
		held[d.ID] = true
		for _, r := range d.Retires {
			held[r.Target] = true
		}
	}
	for i, r := range records {
		if !held[r.ID] {
			return refuse(ErrInvalid, "entry %d is no listed record and no record that a listed retire names", i)
		}
	}
	return nil
}

type carriedItem struct {
	rec *DroppedRecord
	v   Verdict
}

func (c carriedItem) fits(scope string) bool {
	if !c.v.Carried {
		return false
	}
	if scope == scopeTenant {
		return c.rec.Scope == scopeTenant && c.rec.CoversScope(c.v.CarryOn)
	}
	return slices.Contains(c.v.CarryOn, scope[len(scopeServerPrefix):])
}

type carriedItems struct {
	entries map[Target][]carriedItem
	retires map[string][]carriedItem
}

func indexCarried(p Plan) carriedItems {
	c := carriedItems{entries: map[Target][]carriedItem{}, retires: map[string][]carriedItem{}}
	for i := range p.Records {
		d := &p.Records[i]
		for _, e := range d.Entries {
			e.Target.Of = Ref{}
			c.entries[e.Target] = append(c.entries[e.Target], carriedItem{d, e.Verdict})
		}
		for _, r := range d.Retires {
			c.retires[r.Target] = append(c.retires[r.Target], carriedItem{d, r.Verdict})
		}
	}
	return c
}

// checkPair holds 1 pair to checks 3 and 4. A retire of a record that the request does not hold is no carried retire
// ([ReasonTargetNotServed]), so [checkItem] refuses it with no check of its own.
func (c carriedItems) checkPair(tenant string, p Revocation) error {
	if p.Tenant != tenant {
		return refuse(ErrScope, "a record of tenant %s, and the change is for tenant %s", quote([]byte(p.Tenant)), quote([]byte(tenant)))
	}
	// This refuses a role other than the owner, a scope that is no scope, `clear`, an entry that holds `of`, an entry that
	// is no entry, a retire that is no ID, and a record with neither list.
	if _, _, err := NewWriterDraft(KindRevokeOwner, p); err != nil {
		return err
	}
	if p.Add.Len() > 0 && p.Retire.Len() > 0 {
		return refuse(ErrInvalid, "a record that holds add and retire, which the carry never packs together")
	}
	for i, e := range p.Add.All() {
		if err := checkItem(c.entries[e], p.Scope); err != nil {
			return fmt.Errorf("add[%d]: %w", i, err)
		}
	}
	for i, id := range p.Retire.All() {
		if err := checkItem(c.retires[id], p.Scope); err != nil {
			return fmt.Errorf("retire[%d]: %w", i, err)
		}
	}
	return nil
}

func checkItem(holders []carriedItem, scope string) error {
	if len(holders) == 0 {
		return refuse(ErrInvalid, "no listed record holds it")
	}
	if !slices.ContainsFunc(holders, func(h carriedItem) bool { return h.fits(scope) }) {
		return refuse(ErrInvalid, "no listed record carries it on scope %s", quote([]byte(scope)))
	}
	return nil
}
