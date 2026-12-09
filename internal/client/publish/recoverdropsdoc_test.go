package publish

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestTheDropsFactsSayEachRuleOfWhatTheDropsTake(t *testing.T) {
	t.Parallel()
	mac, phone, rk, macRead, phoneRead := keyLineOf(t), keyLineOf(t), keyLineOf(t), p384LineOf(t), p384LineOf(t)
	glassGone, glassKept, narrowing, delegate, deployBot := keyLineOf(t), keyLineOf(t), keyLineOf(t), keyLineOf(t), keyLineOf(t)
	agents := func(pairs ...policydoc.Entry[policydoc.Agent]) policydoc.Entries[policydoc.Agent] {
		e, err := policydoc.NewEntries(pairs...)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	agent := func(name, key string) policydoc.Entry[policydoc.Agent] {
		return policydoc.Entry[policydoc.Agent]{Name: name, Value: policydoc.Agent{Key: key}}
	}
	delegations, err := policydoc.NewEntries(policydoc.Entry[policydoc.Delegation]{Name: "ci", Value: policydoc.Delegation{Keys: policydoc.NewList(delegate), Quorum: 1}})
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey := policydoc.AdminKey{Key: rk, Label: "recovery-1", Kind: policydoc.KindRecovery}
	head := policydoc.Doc{
		AdminKeys:  policydoc.NewList(policydoc.AdminKey{Key: mac, Label: "mac", Kind: "se"}, policydoc.AdminKey{Key: phone, Label: "phone", Kind: "se"}, recoveryKey),
		ReadKeys:   policydoc.NewList(policydoc.ReadKey{Key: macRead, Device: "mac"}, policydoc.ReadKey{Key: phoneRead, Device: "phone"}),
		BreakGlass: policydoc.NewList(glassGone, glassKept), NarrowingKey: narrowing,
		Agents:      agents(agent("alpha", keyLineOf(t)), agent("deploy-bot", deployBot), agent("zeta", keyLineOf(t))),
		Delegations: delegations,
	}
	next := policydoc.Doc{AdminKeys: policydoc.NewList(recoveryKey), BreakGlass: policydoc.NewList(glassKept), Agents: agents(agent("deploy-bot", deployBot))}

	both, lapsing := []string{"db1", "web1"}, keyLineOf(t)
	targetKey, targetCA := keyLineOf(t), keyLineOf(t)
	target := servedTarget(t, targetKey, targetCA, bundle.KindRevokeOwner, "owner")
	retire := bundle.RetireVerdict{Target: target.id, Served: true, Verdict: carriedUnder("", both...).Verdict}
	retire.LapsesOn, retire.LapsesSomewhere = both, true
	a := listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedOn(acting(deployBot, both...), both...), lapsingOn(acting(lapsing, both...), "db1"))
	a.Role, a.Retires = "owner", []bundle.RetireVerdict{retire}
	b := listed("b", "tenant", bundle.CaseNoSigner, both, nil, lapsingOn(acting(lapsing, both...), "web1"))
	b.Role = "owner"
	carryOf := func(t *testing.T, most int) (*carry, carryText) {
		t.Helper()
		c := listedCarry(planOf(a, b), map[string]*commonv1.Entry{target.id: {Object: target.raw}}, "owner")
		c.keep, c.maxLines = keepEvery([]carriedItem{{"a", false, 0}}), most
		servingPlan(c)
		text, err := c.text(head)
		if err != nil {
			t.Fatal(err)
		}
		return c, text
	}
	full := func(t *testing.T) (*carry, carryText) { return carryOf(t, 1<<30) }
	shortLines := func(t *testing.T) (*carry, carryText) { return carryOf(t, 1) }
	flood := func(t *testing.T) (*carry, carryText) {
		t.Helper()
		hosts := make([]string, 4096)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("web-%059d", i)
		}
		var entries []bundle.EntryVerdict
		var kept []carriedItem
		for i := range 48 {
			e := acting(keyLineOf(t), hosts...)
			if i%2 == 0 {
				e = carriedOn(e, hosts...)
				kept = append(kept, carriedItem{"flood", false, i})
			}
			entries = append(entries, e)
		}
		rec := listed("flood", "tenant", bundle.CaseNoSigner, hosts, nil, entries...)
		rec.Role = "owner"
		c := listedCarry(planOf(rec), nil, "owner")
		c.keep = keepEvery(kept)
		servingPlan(c)
		return c, carryText{}
	}
	targetWho, certWho := "the key "+fingerprint(t, targetKey), "ID entry 2 of record 3 under the key "+fingerprint(t, targetCA)

	limitHead, limitKeys := atDecoderLimits(t)
	label := func(s string) *string { return &s }
	tests := []struct {
		name       string
		head, next policydoc.Doc
		carry      func(*testing.T) (*carry, carryText)
		field      func(dropsFacts) any
		want       any
	}{
		{"devices are the dropped admin keys that the owner did not mark lost", head, next, nil,
			func(f dropsFacts) any { return f.Devices }, []droppedDeviceDoc{{Label: "phone", Kind: "se"}}},
		{"keys are by field, labelled where the field gives a label", head, next, nil,
			func(f dropsFacts) any { return f.Keys }, []droppedKeyDoc{
				{Field: keys.CutFieldAdmin, Label: label("mac"), Fingerprint: fingerprint(t, mac)},
				{Field: keys.CutFieldAdmin, Label: label("phone"), Fingerprint: fingerprint(t, phone)},
				{Field: factsFieldReadKeys, Label: label("mac"), Fingerprint: fingerprint(t, macRead)},
				{Field: factsFieldReadKeys, Label: label("phone"), Fingerprint: fingerprint(t, phoneRead)},
				{Field: keys.CutFieldBreakGlass, Fingerprint: fingerprint(t, glassGone)},
				{Field: factsFieldNarrowingKey, Fingerprint: fingerprint(t, narrowing)},
				{Field: factsFieldDelegations, Label: label("ci"), Fingerprint: fingerprint(t, delegate)},
			}},
		{"kept_break_glass are the break-glass keys that the drops keep", head, next, nil,
			func(f dropsFacts) any { return f.KeptBreakGlass }, []keptKeyDoc{{Field: keys.CutFieldBreakGlass, Fingerprint: fingerprint(t, glassKept)}}},
		{"agents are the dropped agents in the order of their names", head, next, nil,
			func(f dropsFacts) any { return f.Agents }, []string{"alpha", "zeta"}},
		{"carried names a kept entry by its agent on the servers it is signed again on", head, next, full,
			func(f dropsFacts) any { return f.Carried }, []byWhoDoc{{Who: "deploy-bot", Servers: both}}},
		{"regains joins the servers where 1 who's entries lapse", head, next, full,
			func(f dropsFacts) any { return f.Regains }, []byWhoDoc{{Who: "the key " + fingerprint(t, lapsing), Servers: both}}},
		{"loses_again names each entry of a retire's target where it stops acting", head, next, full,
			func(f dropsFacts) any { return f.LosesAgain }, []byWhoDoc{{Who: targetWho, Servers: both}, {Who: certWho, Servers: both}}},
		{"a description past its size is short and lists nobody that it counts", head, next, shortLines,
			func(f dropsFacts) any { return []any{f.Short, f.Regains, f.LosesAgain} }, []any{true, []byWhoDoc{}, []byWhoDoc{}}},
		{"lists by who past the object's share are short and list nobody", head, next, flood,
			func(f dropsFacts) any { return []any{f.Short, len(f.Carried), len(f.Regains), len(f.LosesAgain)} }, []any{true, 0, 0, 0}},
		{"a head at the policy decoder's limits lists every key that the drops drop", limitHead, policydoc.Doc{}, nil,
			func(f dropsFacts) any { return len(f.Keys) }, limitKeys},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var cr *carry
			var text carryText
			if tc.carry != nil {
				cr, text = tc.carry(t)
			}
			built, err := newDropsFacts(tc.head, tc.next, []string{"mac"}, cr, text)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := built.encode()
			if err != nil {
				t.Fatal(err)
			}
			f, err := decodeDropsFacts(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := tc.field(f); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("the key is %+v, want %+v", got, tc.want)
			}
			var out bytes.Buffer
			doc := recoverAppDoc{Drops: &recoverAppDrops{Lines: slices.Concat(text.lead, text.listing), dropsFacts: f}}
			if err := writeRecoverAppDoc(&out, doc); err != nil {
				t.Fatal(err)
			}
			if out.Len() > keys.MaxRecoverDocBytes {
				t.Errorf("the document is %d bytes, past the %d that rule 14 allows", out.Len(), keys.MaxRecoverDocBytes)
			}
		})
	}
}

// atDecoderLimits is a head that holds as many keys of each field that `drops.keys` lists as the policy decoder takes, none
// a recovery key, and how many keys a change to an empty policy drops.
func atDecoderLimits(t *testing.T) (policydoc.Doc, int) {
	t.Helper()
	lines := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = keyLineOf(t)
		}
		return out
	}
	var admins []policydoc.AdminKey
	var reads []policydoc.ReadKey
	for i, line := range lines(16) {
		label := "device-" + string(rune('a'+i))
		admins = append(admins, policydoc.AdminKey{Key: line, Label: label, Kind: "se"})
		reads = append(reads, policydoc.ReadKey{Key: p384LineOf(t), Device: label})
	}
	var pairs []policydoc.Entry[policydoc.Delegation]
	for i := range 64 {
		pairs = append(pairs, policydoc.Entry[policydoc.Delegation]{Name: "d" + string(rune('a'+i/26)) + string(rune('a'+i%26)), Value: policydoc.Delegation{Keys: policydoc.NewList(lines(16)...), Quorum: 1}})
	}
	delegations, err := policydoc.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	head := policydoc.Doc{
		AdminKeys: policydoc.NewList(admins...), ReadKeys: policydoc.NewList(reads...), BreakGlass: policydoc.NewList(lines(16)...),
		RoutineCA: keyLineOf(t), CAHost: policydoc.CAHost{Name: "ca", RelayKey: keyLineOf(t)}, NarrowingKey: keyLineOf(t),
		SyncKeys: policydoc.NewList(p384LineOf(t), p384LineOf(t), p384LineOf(t), p384LineOf(t)), Delegations: delegations,
	}
	return head, 16 + 16 + 16 + 1 + 1 + 1 + 4 + 64*16
}

func TestTheDropsWaitPrintsTheRecordedFactsOnARerun(t *testing.T) {
	t.Parallel()
	a := carryRecovery(t)
	a.phoneSigns(t, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: newKeyLine(t)})})
	first := a.dropsWait(t)
	again := a.dropsWait(t)
	if len(first.Drops.Carried) == 0 || len(first.Drops.Keys) == 0 || !reflect.DeepEqual(again.Drops.dropsFacts, first.Drops.dropsFacts) {
		t.Errorf("the rerun printed %+v, and the first run %+v, want the same object with the carried revocation and the dropped keys", again.Drops.dropsFacts, first.Drops.dropsFacts)
	}
}
