package bundle

import "fmt"

// CheckCarry checks pairs, the owner records that a `sign-publish` request asks the helper to sign: each must be an owner
// record of the tenant that holds only entries and retires that [PlanCarry] carries on the pair's scope, unless
// [checkAgentsPair] takes the last pair as the pair of the agents' removed keys. Refusals are [ErrInvalid], [ErrScope] for
// another tenant's pair, and what [PlanCarry] refuses, such as [ErrLimit]. The caller reads no reason from any error.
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
		err := carried.checkPair(in.Change.Tenant, p)
		if err == nil {
			continue
		}
		// Only the last pair may be the pair of the agents, and only when it fails check 4. A pair that fails both is
		// refused for check 4's reason, so a refusal reads the same whether or not check 5 judged the pair.
		if i == len(pairs)-1 && checkAgentsPair(in, p) == nil {
			continue
		}
		return fmt.Errorf("pair %d: %w", i, err)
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

type holders struct {
	items []carriedItem
	reach *reach
}

type reach struct {
	tenant  bool
	servers map[string]bool
}

func reachOf(items []carriedItem) *reach {
	r := &reach{servers: map[string]bool{}}
	var last []string
	for _, c := range items {
		if !c.v.Carried {
			continue
		}
		r.tenant = r.tenant || (c.rec.Scope == scopeTenant && c.rec.CoversScope(c.v.CarryOn))
		if !sameList(last, c.v.CarryOn) {
			for _, s := range c.v.CarryOn {
				r.servers[s] = true
			}
			last = c.v.CarryOn
		}
	}
	return r
}

func sameList(a, b []string) bool { return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0] }

func (r *reach) carries(scope string) bool {
	if scope == scopeTenant {
		return r.tenant
	}
	return r.servers[scope[len(scopeServerPrefix):]]
}

type carriedItems struct {
	entries map[Target]*holders
	retires map[string]*holders
}

func indexCarried(p Plan) carriedItems {
	c := carriedItems{entries: map[Target]*holders{}, retires: map[string]*holders{}}
	for i := range p.Records {
		d := &p.Records[i]
		for _, e := range d.Entries {
			addHolder(c.entries, e.Target, carriedItem{d, e.Verdict})
		}
		for _, r := range d.Retires {
			addHolder(c.retires, r.Target, carriedItem{d, r.Verdict})
		}
	}
	return c
}

func addHolder[K comparable](by map[K]*holders, name K, it carriedItem) {
	h := by[name]
	if h == nil {
		h = &holders{}
		by[name] = h
	}
	h.items = append(h.items, it)
}

// checkPair holds 1 pair to checks 3 and 4. A retire of a record that the request does not hold is no carried retire
// ([ReasonTargetNotServed]), so [checkItem] refuses it with no check of its own.
func (c carriedItems) checkPair(tenant string, p Revocation) error {
	if err := checkOwnerRecord(tenant, p); err != nil {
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

// checkOwnerRecord refuses a pair that is no owner record of tenant: a record of another tenant, a role other than the
// owner, a scope that is no scope, an entry that is no entry, a retire that is no ID, or a record with neither list.
func checkOwnerRecord(tenant string, p Revocation) error {
	if p.Tenant != tenant {
		return refuse(ErrScope, "a record of tenant %s, and the change is for tenant %s", quote([]byte(p.Tenant)), quote([]byte(tenant)))
	}
	_, _, err := NewRevocationDraft(KindRevokeOwner, p)
	return err
}

func checkItem(h *holders, scope string) error {
	if h == nil {
		return refuse(ErrInvalid, "no listed record holds it")
	}
	if h.reach == nil {
		h.reach = reachOf(h.items)
	}
	if !h.reach.carries(scope) {
		return refuse(ErrInvalid, "no listed record carries it on scope %s", quote([]byte(scope)))
	}
	return nil
}
