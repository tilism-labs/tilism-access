package publish

import (
	"cmp"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func listedCarry(plan bundle.Plan, served map[string]*commonv1.Entry, dropped ...string) *carry {
	c := &carry{change: bundle.CarryChange{Tenant: tenant}, plan: plan, entries: served}
	for _, role := range dropped {
		c.change.Dropped = append(c.change.Dropped, bundle.DroppedKey{Role: role})
	}
	return c
}

func servingPlan(c *carry) {
	if c.entries == nil {
		c.entries = map[string]*commonv1.Entry{}
	}
	for _, rec := range c.plan.Records {
		if c.entries[rec.ID] == nil {
			c.entries[rec.ID] = &commonv1.Entry{}
		}
	}
}

func namingOf(t *testing.T, c *carry) carryNames {
	t.Helper()
	served := *c
	served.entries = maps.Clone(c.entries)
	servingPlan(&served)
	naming, err := served.names(policydoc.Doc{})
	if err != nil {
		t.Fatal(err)
	}
	return naming
}

func theListing(t *testing.T, c *carry, keep bool, pairs ...bundle.Revocation) []string {
	t.Helper()
	lines, err := c.listing(namingOf(t, c), keepingAll(c.plan, keep))
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(lines, c.notes(pairs))
}

func carriedUnder(key string, servers ...string) bundle.EntryVerdict {
	e := carriedOn(acting(key, servers...), servers...)
	e.LapsesOn, e.LapsesSomewhere = nil, false
	return e
}

func TestTheListingSaysWhyAnItemIsNotCarried(t *testing.T) {
	t.Parallel()
	key := keyLineOf(t)
	never := ", and it never acted under the stored policy on a judged server."
	entry := "An entry revokes the key " + fingerprint(t, key) + " (every login it gives). It is not carried, because "
	tests := []struct {
		name    string
		reason  bundle.CarryReason
		server  string
		retire  bool
		kase    bundle.CarryCase
		want    string
		wantErr bool
	}{
		{name: "a threshold above 1", reason: bundle.ReasonThreshold, want: entry + "an admin_threshold is above 1" + never},
		{name: "a target that the coordinator does not serve", reason: bundle.ReasonTargetNotServed, retire: true,
			want: "A retire ends the record sha256:gone, which the coordinator does not serve. It is not carried, because the coordinator does not serve its target" + never},
		{name: "no judged server", reason: bundle.ReasonNoJudgedServer, want: entry + "no server of its scope is judged" + never},
		{name: "an item that did not act", reason: bundle.ReasonDidNotAct, server: "web1", want: entry + "it did not act under the stored policy on web1" + never},
		{name: "an entry that render skips", reason: bundle.ReasonRenderSkips, server: "db1", want: entry + "the new grants of its server would skip it on db1" + never},
		{name: "an entry that the owner row refuses", reason: bundle.ReasonOwnerRow, server: "db1", want: entry + "the owner may not revoke it by the new grants of db1" + never},
		{name: "a reason that has no words", reason: bundle.ReasonExpired, wantErr: true},
		{name: "a case that has no words", reason: bundle.ReasonThreshold, kase: bundle.CaseBelowNeed + 1, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := bundle.Verdict{Reason: tc.reason, ReasonServer: tc.server}
			rec := listed("a", "tenant", cmp.Or(tc.kase, bundle.CaseNoSigner), []string{"db1", "web1"}, nil, bundle.EntryVerdict{Target: bundle.Target{Key: key}, Counts: true, Verdict: v})
			if tc.retire {
				rec.Entries, rec.Retires = nil, []bundle.RetireVerdict{{Target: "sha256:gone", Verdict: v}}
			}
			c := listedCarry(planOf(rec), nil)
			lines, err := c.listing(namingOf(t, c), keepingAll(c.plan, false))
			if tc.wantErr {
				if err == nil {
					t.Errorf("the listing is %q, want the refusal of what it can't word", lines)
				}
				return
			}
			if err != nil || len(lines) != 2 || lines[1] != tc.want {
				t.Errorf("the listing is %q (%v), want the line\n%s", lines, err, tc.want)
			}
		})
	}
}

func TestTheListingNamesEachItemAndWhatTheOwnersRecordsDoWithIt(t *testing.T) {
	t.Parallel()
	key := keyLineOf(t)
	both := []string{"db1", "web1"}
	entry := "An entry revokes the key " + fingerprint(t, key) + " (every login it gives). It"
	expired := carriedUnder(key, both...)
	expired.Counts = false
	skipped := listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key, "db1"))
	skipped.Skipped = []bundle.Skip{{Server: "web1", By: "sha256:ends"}, {Server: "db1"}}
	tests := []struct {
		name string
		rec  bundle.DroppedRecord
		keep bool
		want []string
	}{
		{"an entry that the owner's records keep on the whole scope", listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key, both...)), true,
			[]string{entry + " is kept at tenant scope, and it acted under the stored policy on db1, web1."}},
		{"an entry that they keep on some of its scope", listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key, "db1")), true,
			[]string{entry + " is kept on db1, and it acted under the stored policy on db1."}},
		{"an entry that the plan carries and the owner drops", listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key, both...)), false,
			[]string{entry + " is carried and dropped from every record pair, and it acted under the stored policy on db1, web1."}},
		{"an entry that never acted", listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedUnder(key)), false,
			[]string{entry + " is carried and dropped from every record pair, and it never acted under the stored policy on a judged server."}},
		{"an entry that no longer counts", listed("a", "tenant", bundle.CaseNoSigner, both, nil, expired), false, nil},
		{"a record that a retire skips on a server", skipped, false, []string{
			entry + " is carried and dropped from every record pair, and it acted under the stored policy on db1.",
			"It is skipped on web1, where the retire in the record sha256:ends ends it.",
			"It is skipped on db1, where a retire that acted under the stored policy ended it.",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := theListing(t, listedCarry(planOf(tc.rec), nil), tc.keep)
			if !slices.Equal(got[1:], tc.want) || !strings.HasPrefix(got[0], "The dropped key's record a has no signer left: ") {
				t.Errorf("the listing is\n%s\nwant the record's line and then\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

const servedNotAfter = 1_700_000_000

type servedRecord struct {
	raw      []byte
	id, ends string
}

func servedTarget(t *testing.T, key, ca string, kind bundle.Kind, role string) servedRecord {
	t.Helper()
	rev := bundle.Revocation{Tenant: tenant, Role: role, Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: key}, bundle.Target{CA: ca, ID: "build", NotAfter: servedNotAfter})}
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		t.Fatal(err)
	}
	id := bundle.RecordID(raw)
	return servedRecord{raw, id, "A retire ends the record " + id + " of the role " + role + ", which applies on every server of the tenant and holds the key " +
		fingerprint(t, key) + " (every login it gives); ID entry 2 of record 2 under the key " + fingerprint(t, ca) + " (their logins), whose key ID is \"build\". It"}
}

func TestARetireThatStopsActingLosesItsEntriesAgain(t *testing.T) {
	t.Parallel()
	key, ca := keyLineOf(t), keyLineOf(t)
	both := []string{"db1", "web1"}
	graceEnd := time.Unix(servedNotAfter+7*24*3600, 0)
	target := func(kind bundle.Kind, role string) servedRecord { return servedTarget(t, key, ca, kind, role) }
	owner, read, delegate := target(bundle.KindRevokeOwner, "owner"), target(bundle.KindRevokeAgent, "agent"), target(bundle.KindRevokeDelegated, bundle.DelegatedRole("ci"))
	const dropped, kept = " is carried and dropped from every record pair, and it acted under the stored policy on db1, web1.", " is kept at tenant scope, and it acted under the stored policy on db1, web1."
	certLoses := "ID entry 2 of record 2 under the key " + fingerprint(t, ca) + " loses their logins again on every server of the tenant."
	keyLoses := "the key " + fingerprint(t, key) + " loses every login it gives again on every server of the tenant."
	bothLose := strings.TrimSuffix(keyLoses, ".") + "; " + certLoses
	tests := []struct {
		name   string
		target servedRecord
		now    time.Time
		keep   bool
		want   []string
		lead   []string
	}{
		{"a retire that the owner drops", owner, time.Time{}, false, []string{owner.ends + dropped, keyLoses, certLoses}, nil},
		{"a retire that the owner keeps", owner, time.Time{}, true, []string{owner.ends + kept}, nil},
		{"a retire whose target holds an entry at the end of its grace", owner, graceEnd, false, []string{owner.ends + dropped, keyLoses, certLoses}, nil},
		{"a retire whose target holds an entry past its grace", owner, graceEnd.Add(time.Second), false, []string{owner.ends + dropped, keyLoses}, nil},
		{"a retire of a read key's record that the owner drops", read, time.Time{}, false, []string{read.ends + dropped, keyLoses, certLoses}, []string{bothLose}},
		{"a retire of a delegate's record that the owner drops", delegate, time.Time{}, false, []string{delegate.ends + dropped, keyLoses, certLoses}, []string{bothLose}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			retire := bundle.RetireVerdict{Target: tc.target.id, Served: true, Verdict: carriedUnder("", both...).Verdict}
			retire.LapsesOn, retire.LapsesSomewhere = both, true
			rec := listed("a", "tenant", bundle.CaseNoSigner, both, nil)
			rec.Role, rec.Entries, rec.Retires = "owner", nil, []bundle.RetireVerdict{retire}
			c := listedCarry(planOf(rec), map[string]*commonv1.Entry{tc.target.id: {Object: tc.target.raw}})
			c.now = tc.now
			got := theListing(t, c, tc.keep)
			if !slices.Equal(got[1:], tc.want) {
				t.Errorf("the listing is\n%s\nwant after the record's line\n%s", strings.Join(got[1:], "\n"), strings.Join(tc.want, "\n"))
			}
			lead, err := c.retireHeadlines(namingOf(t, c), keepingAll(c.plan, tc.keep))
			if err != nil || !slices.Equal(lead, tc.lead) {
				t.Errorf("the retire's headlines are %q (%v), want %q", lead, err, tc.lead)
			}
		})
	}
}

func TestTheListingEndsWithTheNotesOfTheDroppedRolesAndTheOwnerRoom(t *testing.T) {
	t.Parallel()
	const cap = "The narrowing key is dropped, and a carried entry of it can act on a server that refused it for its cap."
	const never = "A carried entry of the narrowing key or a read key can act on a server that refused its record for another entry, where it never took effect."
	entries := func(n int) []bundle.Target { return make([]bundle.Target, n) }
	room := func(servers string) string {
		return "The carried entries for " + servers + " reach 1,200, which fills the owner room there, so later owner records there are refused with Cap."
	}
	tests := []struct {
		name    string
		dropped string
		pairs   []bundle.Revocation
		want    []string
	}{
		{"a dropped narrowing key", "narrowing", nil, []string{cap, never}},
		{"a dropped read key", "agent", nil, []string{never}},
		{"a dropped admin key", "owner", nil, nil},
		{"1 entry fewer than the room for 1 server", "owner", []bundle.Revocation{{Scope: "server:web1", Add: bundle.NewList(entries(ownerRoom - 1)...)}}, nil},
		{"the room's entries for 1 server", "owner", []bundle.Revocation{{Scope: "server:web1", Add: bundle.NewList(entries(ownerRoom)...)}}, []string{room("web1")}},
		{"the room's entries of the tenant", "owner", []bundle.Revocation{{Scope: "tenant", Add: bundle.NewList(entries(ownerRoom)...)}}, []string{room("db1, web1")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			both := []string{"db1", "web1"}
			c := listedCarry(planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil)), nil, tc.dropped)
			c.servers = []bundle.CarryServer{{Name: "db1", InHead: true, InNext: true}, {Name: "web1", InHead: true, InNext: true}}
			got := theListing(t, c, false, tc.pairs...)
			if !slices.Equal(got[1:], tc.want) {
				t.Errorf("the notes are %q, want %q", got[1:], tc.want)
			}
		})
	}
}

func TestTheDecodersOwnerRoomIsBundles(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("../../../decode/crates/tlmaccess-decode/src/sign_publish/carried.rs")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^const OWNER_ROOM: usize = ([0-9_]+);$`).FindSubmatch(src)
	if m == nil {
		t.Fatal("carried.rs has no line const OWNER_ROOM: usize = N;")
	}
	if got, err := strconv.Atoi(strings.ReplaceAll(string(m[1]), "_", "")); err != nil || got != ownerRoom {
		t.Errorf("the decoder's OWNER_ROOM is %s; want bundle's %d", m[1], ownerRoom)
	}
}
