package verify

import (
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

func (x fixture) agentHost() (bundle.Grants, bundle.Parsed) {
	x.t.Helper()
	g := x.base()
	g.ReadKeys = bundle.NewList(x.rk1.line, x.rk2.line)
	g.AdminThreshold = 2
	agents, err := bundle.NewEntries(bundle.Entry[bundle.Agent]{Name: "agent-1", Value: bundle.Agent{Keys: bundle.NewList(x.f.line)}})
	if err != nil {
		x.t.Fatal(err)
	}
	g.Agents = agents
	return g, x.applied(x.encode(g))
}

func TestARecordIsKeptOnlyWithinTheHostsSafetyNet(t *testing.T) {
	x := newFixture(t)
	g, p := x.agentHost()

	agentRoom, _, _ := bundle.SafetyNetRoom("agent")
	perRecord := agentRoom / 50
	var serial, ts uint64
	expired, spent := now.Unix()-3600, now.Unix()-8*24*3600
	entries := func(n int, notAfter int64) []bundle.Target {
		out := make([]bundle.Target, n)
		for i := range out {
			serial++
			out[i] = bundle.Target{CA: x.r.line, Serial: serial, NotAfter: notAfter}
		}
		return out
	}
	record := func(add []bundle.Target) []byte {
		ts++
		return x.revocation(bundle.KindRevokeAgent, bundle.Revocation{Tenant: g.Tenant, Role: "agent", Scope: "tenant", TS: ts, Add: bundle.NewList(add...)})
	}
	held := func(add []bundle.Target, by ...keyPair) bundle.Stored {
		st := x.held(bundle.NamespaceRevokeAgent, record(add), by...)
		st.Refused = true
		return st
	}
	fill := func(n int) []bundle.Stored {
		out := make([]bundle.Stored, n)
		for i := range out {
			out[i] = held(entries(perRecord, expired), x.rk1)
		}
		return out
	}
	revokeAgentKey := []bundle.Target{{Key: x.f.line}}
	candidate := func(by ...keyPair) Signed {
		raw := record(revokeAgentKey)
		return Signed{raw, x.sign(bundle.NamespaceRevokeAgent, raw, by...)}
	}
	retire := func(target string) bundle.Stored {
		raw := x.revocation(bundle.KindRevokeOwner, bundle.Revocation{Tenant: g.Tenant, Role: "owner", Scope: "tenant", TS: 1, Retire: bundle.NewList(target)})
		return x.held(bundle.NamespaceRevokeOwner, raw, x.a)
	}
	copiesOf := func(add []bundle.Target) []bundle.Stored {
		half := len(add) / 2
		return []bundle.Stored{held(add[:half], x.rk1), held(add[half:], x.rk1)}
	}

	original := record(revokeAgentKey)
	better := Signed{original, x.sign(bundle.NamespaceRevokeAgent, original, x.rk1, x.rk2)}

	originals := make([][]bundle.Target, 49)
	freeing := make([]bundle.Stored, 49)
	for i := range freeing {
		originals[i] = entries(perRecord, expired)
		freeing[i] = held(originals[i], x.rk1)
	}

	pair := []Signed{candidate(x.rk1), candidate(x.rk1)}
	if bundle.RecordID(pair[0].Raw) < bundle.RecordID(pair[1].Raw) {
		pair[0], pair[1] = pair[1], pair[0]
	}

	spentRecord, retiredRecord := held(entries(perRecord, spent), x.rk1), held(entries(perRecord, expired), x.rk1)

	ownerRecord := func(add []bundle.Target) []byte {
		ts++
		return x.revocation(bundle.KindRevokeOwner, bundle.Revocation{Tenant: g.Tenant, Role: "owner", Scope: "tenant", TS: ts, Add: bundle.NewList(add...)})
	}
	ownerFill := func(n, missing int, by ...keyPair) []bundle.Stored {
		out := make([]bundle.Stored, n)
		for i := range out {
			size := perRecord
			if i == n-1 {
				size -= missing
			}
			out[i] = x.held(bundle.NamespaceRevokeOwner, ownerRecord(entries(size, expired)), by...)
		}
		return out
	}
	revokeOwnerKey := []bundle.Target{{Key: x.f.line}}
	ownerOriginal := ownerRecord(revokeOwnerKey)
	ownerBetter := Signed{ownerOriginal, x.sign(bundle.NamespaceRevokeOwner, ownerOriginal, x.a, x.b)}
	var ownerLater Signed
	for ownerLater.Raw == nil || bundle.RecordID(ownerLater.Raw) < bundle.RecordID(ownerOriginal) {
		raw := ownerRecord(revokeOwnerKey)
		ownerLater = Signed{raw, x.sign(bundle.NamespaceRevokeOwner, raw, x.a)}
	}
	heldOwner := append(append(ownerFill(200, 0, x.a, x.b), ownerFill(200, 1, x.a)...),
		x.held(bundle.NamespaceRevokeOwner, ownerOriginal, x.a))

	for _, tc := range []struct {
		name  string
		held  []bundle.Stored
		round []Signed
		kept  []bool
	}{
		{"an agent record that takes its room past 600 entries", fill(50), []Signed{candidate(x.rk1)}, []bool{false}},
		{"an agent record whose room is full, whose repeated entries count as any entry",
			append(append([]bundle.Stored{}, freeing...), copiesOf(originals[0])...), []Signed{candidate(x.rk1)}, []bool{false}},
		{"2 agent records of 1 round when the room has space for 1",
			append(fill(49), held(entries(perRecord-1, expired), x.rk1)), pair, []bool{false, true}},
		{"a room that its spent records would fill", append(fill(49), spentRecord), []Signed{candidate(x.rk1)}, []bool{true}},
		{"a room that a retired record which the host still holds fills",
			append(fill(49), retiredRecord, retire(retiredRecord.ID)), []Signed{candidate(x.rk1)}, []bool{false}},
		{"a better copy of a held record in a full room",
			append(fill(49), held(entries(perRecord-1, expired), x.rk1), x.held(bundle.NamespaceRevokeAgent, original, x.rk1)), []Signed{better}, []bool{true}},
		{"a record that a refused better copy of a held record leaves in its room", heldOwner, []Signed{ownerBetter, ownerLater}, []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeState{applied: &p, records: tc.held}
			got, err := New(x.verifier, st, nil).Records(t.Context(), tc.round, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range got {
				if v.Kept != tc.kept[i] {
					t.Errorf("record %d: kept %v (%v), want %v", i, v.Kept, v.Reason, tc.kept[i])
				}
				if tc.kept[i] {
					if v.Outcome != Accepted {
						t.Errorf("record %d: %v (%v), want Accepted, so that the net alone decides", i, v.Outcome, v.Reason)
					}
					continue
				}
				if !errors.Is(v.Reason, ErrSafetyNet) || !errors.Is(v.Reason, bundle.ErrCap) || v.Outcome != Refused {
					t.Errorf("record %d: %v with reason %v, want Refused for ErrSafetyNet and ErrCap", i, v.Outcome, v.Reason)
				}
				if v.Namespace != "" || v.Signers != nil || v.Basis != "" || !reflect.ValueOf(v.Record).IsZero() {
					t.Errorf("record %d: a refused record carries %+v, want nothing but its verdict", i, v)
				}
			}
		})
	}
}

func TestAnInertRecordCountsOnceInItsRoomAgainstTheHostsSafetyNet(t *testing.T) {
	x := newFixture(t)
	_, p := x.agentHost()
	_, room, _ := bundle.SafetyNetRoom("agent")
	inertHeld := func(n int) []bundle.Stored {
		out := make([]bundle.Stored, n)
		for i := range out {
			out[i] = x.held(bundle.NamespaceRevokeAgent, fmt.Appendf(nil, "inert %d", i), x.rk1)
		}
		return out
	}
	raw := []byte("an inert candidate")
	candidate := Signed{raw, x.sign(bundle.NamespaceRevokeAgent, raw, x.rk1)}
	narrowing := Signed{raw, x.sign(bundle.NamespaceRevokeNarrowing, raw, x.n)}
	twoSigners := Signed{raw, x.sign(bundle.NamespaceRevokeAgent, raw, x.rk1, x.rk2)}
	for _, tc := range []struct {
		name  string
		held  []bundle.Stored
		round []Signed
		kept  []bool
	}{
		{"an inert agent record in a room that inert records fill", inertHeld(room), []Signed{candidate}, []bool{false}},
		{"2 copies of 1 inert agent record when the room has space for 1", inertHeld(room - 1), []Signed{candidate, candidate}, []bool{true, false}},
		{"a later copy with more signers when the room has space for 1", inertHeld(room - 1), []Signed{candidate, twoSigners}, []bool{false, true}},
		{"2 copies of 1 inert record in 2 rooms, narrowing first, when the lower namespace's room is full", inertHeld(room), []Signed{narrowing, candidate}, []bool{false, false}},
		{"2 copies of 1 inert record in 2 rooms, agent first, when the lower namespace's room is full", inertHeld(room), []Signed{candidate, narrowing}, []bool{false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := New(x.verifier, &fakeState{applied: &p, records: tc.held}, nil).Records(t.Context(), tc.round, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			wantNetReason := !slices.Contains(tc.kept, true)
			for i, v := range got {
				refusedByNet := errors.Is(v.Reason, ErrSafetyNet) && errors.Is(v.Reason, bundle.ErrCap)
				if v.Kept != tc.kept[i] || v.Outcome != Refused || refusedByNet != wantNetReason {
					t.Errorf("record %d: kept %v, %v with reason %v; want kept %v, Refused, and the net's reason only when no copy is kept", i, v.Kept, v.Outcome, v.Reason, tc.kept[i])
				}
			}
		})
	}
}

func TestTheCopyOfARecordThatRanksHighestIsTheOneKeptInARoundAndAgainstTheHostsCopy(t *testing.T) {
	x := newFixture(t)
	_, p := x.agentHost()
	raw := x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{Key: x.f.line})
	parses := Signed{raw, x.sign(bundle.NamespaceRevokeAgent, raw, x.rk1)}
	inertTwo := Signed{raw, x.sign(bundle.NamespaceRevokeOwner, raw, x.a, x.b)}
	inertOne := Signed{raw, x.sign(bundle.NamespaceRevokeNarrowing, raw, x.n)}
	quarantined := x.held(bundle.NamespaceRevokeAgent, raw, x.rk1)
	quarantined.Load = func() ([]byte, error) { return nil, errors.New("the file is damaged") }
	spentRaw := x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{CA: x.r.line, Serial: 7, NotAfter: now.Add(-8 * 24 * time.Hour).Unix()})
	spentInert := Signed{spentRaw, x.sign(bundle.NamespaceRevokeNarrowing, spentRaw, x.n)}
	for _, tc := range []struct {
		name     string
		held     []bundle.Stored
		round    []Signed
		kept     []bool
		outcomes []Outcome
		stored   string
	}{
		{"a copy that parses against an inert copy with more signers in 1 round",
			nil, []Signed{parses, inertTwo}, []bool{true, false}, []Outcome{Accepted, Accepted}, bundle.NamespaceRevokeAgent},
		{"an inert copy with more signers against a held copy that parses",
			[]bundle.Stored{x.held(bundle.NamespaceRevokeAgent, raw, x.rk1)}, []Signed{inertTwo}, []bool{false}, []Outcome{Stale}, ""},
		{"an inert copy that ties a held inert copy",
			[]bundle.Stored{x.held(bundle.NamespaceRevokeNarrowing, raw, x.n)}, []Signed{inertOne}, []bool{false}, []Outcome{Stale}, ""},
		{"an inert copy with more signers against a held inert copy",
			[]bundle.Stored{x.held(bundle.NamespaceRevokeNarrowing, raw, x.n)}, []Signed{inertTwo}, []bool{true}, []Outcome{Refused}, bundle.NamespaceRevokeOwner},
		{"a copy that parses against a held inert copy with more signers",
			[]bundle.Stored{x.held(bundle.NamespaceRevokeOwner, raw, x.a, x.b)}, []Signed{parses}, []bool{true}, []Outcome{Accepted}, bundle.NamespaceRevokeAgent},
		{"an inert copy against a held copy that does not load",
			[]bundle.Stored{quarantined}, []Signed{inertTwo}, []bool{false}, []Outcome{Stale}, ""},
		{"a copy that parses against a held copy that does not load",
			[]bundle.Stored{quarantined}, []Signed{parses}, []bool{true}, []Outcome{Accepted}, bundle.NamespaceRevokeAgent},
		{"an inert copy against a held copy that parses and that the mark spends",
			[]bundle.Stored{x.held(bundle.NamespaceRevokeAgent, spentRaw, x.rk1)}, []Signed{spentInert}, []bool{false}, []Outcome{Stale}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := New(x.verifier, &fakeState{applied: &p, records: tc.held}, nil).Records(t.Context(), tc.round, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range got {
				if v.Kept != tc.kept[i] || v.Outcome != tc.outcomes[i] {
					t.Errorf("record %d: kept %v, %v (%v); want kept %v, %v", i, v.Kept, v.Outcome, v.Reason, tc.kept[i], tc.outcomes[i])
				}
				if v.Kept && v.Namespace != tc.stored {
					t.Errorf("record %d: kept in %s, want %s", i, v.Namespace, tc.stored)
				}
			}
		})
	}
}

func TestWhileARecordIsQuarantinedTheCapDefersAndExemptsOnlyAReplacingCopyThatRevokesNoMore(t *testing.T) {
	x := newFixture(t)
	g, p := x.agentHost()
	var serial, ts uint64
	record := func(n int, notAfter int64) []byte {
		add := make([]bundle.Target, n)
		for i := range add {
			serial++
			add[i] = bundle.Target{CA: x.r.line, Serial: serial, NotAfter: notAfter}
		}
		ts++
		return x.revocation(bundle.KindRevokeAgent, bundle.Revocation{Tenant: g.Tenant, Role: "agent", Scope: "tenant", TS: ts, Add: bundle.NewList(add...)})
	}
	stored := func(n int, notAfter int64, refused bool) []bundle.Stored {
		out := make([]bundle.Stored, n)
		for i := range out {
			out[i] = x.held(bundle.NamespaceRevokeAgent, record(400, notAfter), x.rk1)
			out[i].Refused = refused
		}
		return out
	}
	quarantined := func(raw []byte) bundle.Stored {
		st := x.held(bundle.NamespaceRevokeAgent, raw, x.rk1)
		st.Load = func() ([]byte, error) { return nil, errors.New("the file is damaged") }
		return st
	}
	candidate := x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{Key: x.f.line})
	round := []Signed{{candidate, x.sign(bundle.NamespaceRevokeAgent, candidate, x.rk1)}}
	other := x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{CA: x.r.line, ID: "agent-1"})
	together := append(slices.Clone(round), Signed{other, x.sign(bundle.NamespaceRevokeAgent, other, x.rk1)})
	future, expired := now.Unix()+3600, now.Unix()-3600
	covers := liveSetOf{keyThing(t, x.f.line)}

	pastCap, netFull := stored(1, future, false), stored(50, expired, true)
	for _, tc := range []struct {
		name    string
		held    []bundle.Stored
		round   []Signed
		live    LiveSet
		outcome Outcome
		kept    bool
		why     error
	}{
		{"a record that the cap refuses while another record does not load",
			append(pastCap, quarantined(record(1, future))), nil, covers, Deferred, false, ErrCapWaits},
		{"the copy that replaces a record that does not load, in a role past its cap",
			append(pastCap, quarantined(candidate)), nil, covers, Accepted, true, nil},
		{"the copy that replaces a record that does not load and revokes what the live set lacks, in a role past its cap",
			append(pastCap, quarantined(candidate)), nil, liveSetOf{}, Refused, true, bundle.ErrCap},
		{"2 copies that replace 2 records that do not load and revoke what the live set lacks, which arrive together, in a role past its cap",
			append(pastCap, quarantined(candidate), quarantined(other)), together, liveSetOf{}, Refused, true, bundle.ErrCap},
		{"the copy that a live set would cover, in a role past its cap, while the set fails after the thing that covers it",
			append(pastCap, quarantined(candidate)), nil, noLiveSet{covers[0]}, Deferred, false, ErrCapWaits},
		{"the copy that replaces a record that does not load, in a room that the net holds full",
			append(netFull, quarantined(candidate)), nil, covers, Accepted, true, nil},
		{"the copy that replaces a record that does not load and revokes what the live set lacks, in a room that the net holds full",
			append(netFull, quarantined(candidate)), nil, liveSetOf{}, Refused, false, ErrSafetyNet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.round
			if in == nil {
				in = round
			}
			c := New(x.verifier, &fakeState{applied: &p, records: tc.held}, tc.live)
			got, err := c.Records(t.Context(), in, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range got {
				if v.Outcome != tc.outcome || v.Kept != tc.kept || !errors.Is(v.Reason, tc.why) || (tc.why == nil) != (v.Reason == nil) ||
					v.Reason != nil && !errors.Is(v.Reason, bundle.ErrCap) {
					t.Errorf("record %d: %v, kept %v, reason %v; want %v, kept %v and a reason of the cap that wraps %v", i, v.Outcome, v.Kept, v.Reason, tc.outcome, tc.kept, tc.why)
				}
			}
		})
	}
}

func keyThing(t *testing.T, line string) bundle.Thing {
	t.Helper()
	k, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	p := bundle.PrintOf(k)
	th, err := bundle.ThingOf(bundle.ThingLine{Key: hex.EncodeToString(p.Fingerprint[:]), Secret: hex.EncodeToString(p.Secret[:])})
	if err != nil {
		t.Fatal(err)
	}
	return th
}

type liveSetOf []bundle.Thing

func (s liveSetOf) LiveRevoked() bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) {
		for _, th := range s {
			if !yield(th, nil) {
				return
			}
		}
	}
}

type noLiveSet []bundle.Thing

func (s noLiveSet) LiveRevoked() bundle.RevokedSet {
	return func(yield func(bundle.Thing, error) bool) {
		for _, th := range s {
			if !yield(th, nil) {
				return
			}
		}
		yield(bundle.Thing{}, errors.New("the live generation's revoked set is not the file that was installed"))
	}
}

func TestARecordSpentByTheLastReportsMarkIsAcceptedAndNotKept(t *testing.T) {
	x := newFixture(t)
	p := x.applied(x.encode(x.base()))
	cert := bundle.Target{CA: x.r.line, Serial: 7, NotAfter: now.Add(-8 * 24 * time.Hour).Unix()}
	raw := x.record(bundle.KindRevokeNarrowing, "narrowing", "tenant", cert)
	round := []Signed{{raw, x.sign(bundle.NamespaceRevokeNarrowing, raw, x.n)}, {raw, x.sign(bundle.NamespaceRevokeOwner, raw, x.a)}}
	for _, tc := range []struct {
		name     string
		reported time.Time
		kept     bool
	}{
		{"a record spent by the mark of the last report", now, false},
		{"a record that only a later mark spends", now.Add(-48 * time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := New(x.verifier, &fakeState{applied: &p}, nil).Records(t.Context(), round, now, tc.reported)
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range got {
				if want := i == 0 && tc.kept; v.Kept != want || v.Outcome != Accepted || v.Reason != nil {
					t.Errorf("record %d: kept %v, %v with reason %v; want kept %v, Accepted, and no reason", i, v.Kept, v.Outcome, v.Reason, want)
				}
			}
		})
	}
}

func TestTwoCopiesThatTieInKindSignersAndNamespaceKeepTheLowerRoomWhateverTheOrderOfTheRound(t *testing.T) {
	x := newFixture(t)
	ka, kb := newKey(t, "delegate a"), newKey(t, "delegate b")
	g := x.base()
	g.Delegations = delegations(t, delegation("a", ka), delegation("b", kb))
	p := x.applied(x.encode(g))
	raw := x.record(bundle.KindRevokeAgent, "agent", "tenant", bundle.Target{Key: x.f.line})
	inA := Signed{raw, x.sign(bundle.NamespaceRevokeDelegated, raw, ka)}
	inB := Signed{raw, x.sign(bundle.NamespaceRevokeDelegated, raw, kb)}
	for _, tc := range []struct {
		name  string
		round []Signed
		kept  []bool
	}{
		{"the lower room first", []Signed{inA, inB}, []bool{true, false}},
		{"the lower room last", []Signed{inB, inA}, []bool{false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := New(x.verifier, &fakeState{applied: &p}, nil).Records(t.Context(), tc.round, now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range got {
				if v.Kept != tc.kept[i] {
					t.Errorf("record %d: kept %v (%v), want %v", i, v.Kept, v.Reason, tc.kept[i])
				}
			}
		})
	}
}
