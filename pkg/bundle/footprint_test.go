package bundle

import "testing"

func TestABasisChangesOnlyWithWhatAScopeRefusalReads(t *testing.T) {
	narrowing := record("narrowing", Target{CA: testKey(20), Serial: 1, NotAfter: 2_000_000_000}, Target{Key: testKey(21)},
		Target{CA: testKey(5), ID: "agent-z"})
	agent := record("agent", Target{Key: testKey(21)}, Target{CA: testKey(5), ID: "agent-z"})
	delegate := record("delegated:dev", Target{CA: testKey(11), Serial: 1})
	withAgent := func(name string, key int) func(*Grants) {
		return func(g *Grants) { g.Agents = put(g.Agents, name, Agent{Keys: NewList(testKey(key))}) }
	}
	for _, row := range []struct {
		name    string
		rev     Revocation
		edit    func(*Grants)
		changed bool
	}{
		{"a narrowing key that is rotated", narrowing, func(g *Grants) { g.NarrowingKey = testKey(22) }, true},
		{"a delegation that no longer signs certificates", delegate, func(g *Grants) {
			d, _ := g.Delegations.Get("dev")
			d.Scope.Kinds = NewList("policy")
			g.Delegations = put(g.Delegations, "dev", d)
		}, true},
		{"a CA that becomes the routine CA", narrowing, func(g *Grants) { g.RoutineCA = testKey(20) }, true},
		{"a key that becomes an agent's", agent, withAgent("agent-y", 21), true},
		{"an ID that becomes an agent's name", agent, withAgent("agent-z", 23), true},
		{"an agent whose name and key no entry names", agent, withAgent("agent-y", 23), false},
		{"an agent whose name and key a narrowing record names", narrowing, withAgent("agent-z", 21), false},
	} {
		t.Run(row.name, func(t *testing.T) {
			fp, err := FootprintOf(row.rev)
			if err != nil {
				t.Fatal(err)
			}
			g := revGrants()
			was := NewBases(g).Of(fp)
			row.edit(&g)
			if now := NewBases(g).Of(fp); (now != was) != row.changed {
				t.Errorf("the basis went from %s to %s; want it changed %v", was, now, row.changed)
			}
		})
	}
}
