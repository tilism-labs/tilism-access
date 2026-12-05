package publish

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

type headlineWorld struct {
	dropped, kept ssh.PublicKey
	change        bundle.CarryChange
}

func newHeadlineWorld(t *testing.T) headlineWorld {
	t.Helper()
	w := headlineWorld{dropped: parsedKey(t, keyLineOf(t)), kept: parsedKey(t, keyLineOf(t))}
	w.change = bundle.CarryChange{Tenant: "acme", Dropped: []bundle.DroppedKey{{Role: "agent", Key: w.dropped}}}
	return w
}

func parsedKey(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func keepingAll(plan bundle.Plan, keep bool) itemKeep {
	return func(id string, retire bool, index int) keptItem {
		d := plan.Find(id)
		if d == nil || !keep {
			return keptItem{}
		}
		var verdict bundle.Verdict
		if retire {
			verdict = d.Retires[index].Verdict
		} else {
			verdict = d.Entries[index].Verdict
		}
		return keptItem{kept: verdict.Carried, tenant: verdict.Carried}
	}
}

func keeping(keep bool) func(bundle.Plan) itemKeep {
	return func(plan bundle.Plan) itemKeep { return keepingAll(plan, keep) }
}

func (w headlineWorld) headlines(t *testing.T, plan bundle.Plan, keep itemKeep) []string {
	t.Helper()
	signers := map[string][]ssh.PublicKey{}
	for _, rec := range plan.Records {
		signers[rec.ID] = []ssh.PublicKey{w.dropped}
	}
	return entryHeadlines(t, w.change, plan, signers, keep)
}

func entryHeadlines(t *testing.T, change bundle.CarryChange, plan bundle.Plan, signers map[string][]ssh.PublicKey, keep itemKeep) []string {
	t.Helper()
	c := &carry{change: change, plan: plan}
	h, err := headlinesOf(policydoc.Doc{}, namingOf(t, c), change, plan, signers, keep)
	if err != nil {
		t.Fatal(err)
	}
	return h.lines(len(h.headlines) > maxHeadlines)
}

func acting(key string, servers ...string) bundle.EntryVerdict {
	return bundle.EntryVerdict{Target: bundle.Target{Key: key}, Counts: true, Verdict: bundle.Verdict{ActedOn: servers, LapsesOn: servers, LapsesSomewhere: true}}
}

func lapsingOn(e bundle.EntryVerdict, servers ...string) bundle.EntryVerdict {
	e.LapsesOn = servers
	return e
}

func carriedOn(e bundle.EntryVerdict, servers ...string) bundle.EntryVerdict {
	e.Carried, e.CarryOn = true, servers
	return e
}

func actingKeys(t *testing.T, n int, servers ...string) []bundle.EntryVerdict {
	t.Helper()
	var out []bundle.EntryVerdict
	for range n {
		out = append(out, acting(keyLineOf(t), servers...))
	}
	return out
}

func listed(id, scope string, kase bundle.CarryCase, judged, unjudged []string, entries ...bundle.EntryVerdict) bundle.DroppedRecord {
	return bundle.DroppedRecord{ID: id, Role: "agent", Scope: scope, Case: kase, Judged: judged, Unjudged: unjudged, Entries: entries}
}

func planOf(recs ...bundle.DroppedRecord) bundle.Plan { return bundle.Plan{Records: recs} }

func regains(t *testing.T, key, servers string) string {
	t.Helper()
	return "the key " + fingerprint(t, key) + " regains every login it gives on " + servers + " when this takes effect"
}

func TestTheGoHeadlinesAreTheDecodersForTheSameInput(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	both := []string{"db1", "web1"}
	key, narrowed, ca := keyLineOf(t), keyLineOf(t), keyLineOf(t)
	dropped := lapsingOn(carriedOn(acting(key, both...), both...), "web1")
	alice := bundle.EntryVerdict{Target: bundle.Target{CA: ca, Principal: "alice"}, Counts: true, Verdict: bundle.Verdict{ActedOn: []string{"db1"}, LapsesSomewhere: true}}
	many := actingKeys(t, 17, both...)
	var manyHeadlines []string
	for _, e := range many {
		manyHeadlines = append(manyHeadlines, regains(t, e.Target.Key, "every server of the tenant"))
	}
	shared := carriedOn(acting(key, "db1"), "db1")
	serverPairOnly := planOf(listed("a", "tenant", bundle.CaseNoSigner, []string{"db1"}, nil, shared), listed("b", "server:db1", bundle.CaseNoSigner, []string{"db1"}, nil, shared))
	tests := []struct {
		name string
		plan bundle.Plan
		keep func(bundle.Plan) itemKeep
		want []string
	}{
		{"an entry that acted and that no pair keeps", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, acting(key, both...))), keeping(true),
			[]string{regains(t, key, "every server of the tenant") + "."}},
		{"a narrowed tenant record that has a server the carry did not judge", planOf(listed("a", "tenant", bundle.CaseNoSigner, []string{"db1"}, []string{"web1"}, carriedOn(acting(narrowed, "db1"), "db1"))), keeping(true),
			[]string{regains(t, narrowed, "every server enrolled later") + "; the key " + fingerprint(t, narrowed) + " may regain every login it gives on web1."}},
		{"17 entries that regain", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, many...)), keeping(true),
			[]string{
				"17 revocations that only the key " + ssh.FingerprintSHA256(w.dropped) + " signed stop when this takes effect, giving back access that 17 revocation entries took away on every server of the tenant.",
				strings.Join(manyHeadlines, "; ") + ".",
			}},
		{"a carried entry that the owner drops names its LapsesOn", planOf(listed("a", "tenant", bundle.CaseBelowNeed, both, nil, dropped)), keeping(false),
			[]string{regains(t, key, "web1, every server enrolled later") + "."}},
		{"an entry that lapses only on a judged server where it did not act", planOf(listed("a", "tenant", bundle.CaseBelowNeed, both, nil, alice)), keeping(false),
			[]string{"alice regains every line of the key " + fingerprint(t, ca) + " on every server enrolled later when this takes effect."}},
		{"a tenant record's entry that only a pair of a server keeps", serverPairOnly, func(p bundle.Plan) itemKeep {
			return keptBy(p, []bundle.Revocation{{Scope: "server:db1", Add: bundle.NewList(shared.Target)}})
		},
			[]string{regains(t, key, "every server enrolled later") + "."}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := w.headlines(t, tc.plan, tc.keep(tc.plan))
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestKeptByKeepsNothingThePlanDoesNotCarry(t *testing.T) {
	t.Parallel()
	key, both := keyLineOf(t), []string{"db1", "web1"}
	twin := acting(key, both...)
	plan := planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, twin), listed("b", "tenant", bundle.CaseNoSigner, both, nil, carriedOn(twin, both...)))
	keep := keptBy(plan, []bundle.Revocation{{Scope: "tenant", Add: bundle.NewList(twin.Target)}})
	if got := keep("a", false, 0); got != (keptItem{}) {
		t.Errorf("the uncarried entry of a is kept as %+v, want no keep", got)
	}
	if got := keep("b", false, 0); !got.kept || !got.tenant {
		t.Errorf("the carried entry of b is kept as %+v, want a keep at the tenant's scope", got)
	}
}

func TestAnEntryThatGivesNoAccessBackIsNeverHeadlined(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	key := keyLineOf(t)
	both := []string{"db1", "web1"}
	expired := acting(key, both...)
	expired.Counts = false
	supported := bundle.EntryVerdict{Target: bundle.Target{Key: key}, Counts: true, Verdict: bundle.Verdict{ActedOn: []string{"db1"}}}
	tests := []struct {
		name string
		plan bundle.Plan
		keep bool
		want []string
	}{
		{"an entry that the owner keeps on the whole scope", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, carriedOn(acting(key, both...), both...))), true, nil},
		{"an entry that never acted", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, acting(key))), true, nil},
		{"an entry that no longer counts", planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, expired)), true, nil},
		{"a case 2 entry that lapses nowhere", planOf(listed("a", "tenant", bundle.CaseBelowNeed, both, nil, supported)), false, nil},
		{"a case 2 entry that 1 of its 2 servers still supports", planOf(listed("a", "tenant", bundle.CaseBelowNeed, both, nil, lapsingOn(acting(key, both...), "web1"))), true,
			[]string{regains(t, key, "web1, every server enrolled later") + "."}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := w.headlines(t, tc.plan, keepingAll(tc.plan, tc.keep))
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestMoreThan16LapsingEntriesLeadWithACountHeadline(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	other := parsedKey(t, keyLineOf(t))
	w.change.Dropped = append(w.change.Dropped, bundle.DroppedKey{Role: "agent", Key: other})
	both := []string{"db1", "web1"}
	fp, otherFP := "the key "+ssh.FingerprintSHA256(w.dropped), "the key "+ssh.FingerprintSHA256(other)
	tests := []struct {
		name    string
		plan    bundle.Plan
		signers map[string][]ssh.PublicKey
		want    string
	}{
		{"16 regains and 1 may regain",
			planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 16, both...)...),
				listed("b", "server:web2", bundle.CaseNoSigner, nil, []string{"web2"}, acting(keyLineOf(t)))),
			map[string][]ssh.PublicKey{"a": {w.dropped}, "b": {w.dropped}},
			"17 revocations that only " + fp + " signed stop when this takes effect, giving back access that 17 revocation entries took away on db1, web1, web2, every server enrolled later"},
		{"17 regains, 1 of a record of case 2 that a key of next also signed",
			planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 16, both...)...),
				listed("b", "tenant", bundle.CaseBelowNeed, both, nil, actingKeys(t, 1, both...)...)),
			map[string][]ssh.PublicKey{"a": {w.dropped}, "b": {w.kept, w.dropped}},
			"17 revocations that " + fp + " signed stop when this takes effect, giving back access that 17 revocation entries took away on every server of the tenant"},
		{"17 regains that 2 dropped keys signed",
			planOf(listed("a", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 16, both...)...),
				listed("b", "tenant", bundle.CaseNoSigner, both, nil, actingKeys(t, 1, both...)...)),
			map[string][]ssh.PublicKey{"a": {w.kept, other}, "b": {w.dropped}},
			"17 revocations that only " + otherFP + " or " + fp + " signed stop when this takes effect, giving back access that 17 revocation entries took away on every server of the tenant"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lines := entryHeadlines(t, w.change, tc.plan, tc.signers, keepingAll(tc.plan, false))
			if len(lines) != 2 || lines[0] != tc.want+"." {
				t.Errorf("the lines are %.500q, want 2 lines, the first of them the count headline\n%s", lines, tc.want+".")
			}
		})
	}
}

func TestTheHeadlinesOfADroppedKeyPrintBeforeTheVersionLine(t *testing.T) {
	t.Parallel()
	w := newHeadlineWorld(t)
	plan := planOf(listed("a", "tenant", bundle.CaseNoSigner, []string{"db1"}, nil, acting(keyLineOf(t), "db1")))
	headlines := w.headlines(t, plan, keepingAll(plan, false))
	const device = "This change adds the device laptop."
	for _, tc := range []struct {
		name      string
		headlines []string
		device    string
		diff      []policy.Change
		counted   string
	}{
		{"a change that gives access back", headlines, "", nil, ""},
		{"a change that gives none", nil, "", nil, ""},
		{"a change that gives access back and adds a device", headlines, device, nil, ""},
		{"a change that gives access back over a policy that widens nothing", headlines, "", []policy.Change{{Words: "the host db1"}},
			"0 of the policy's changes widen access."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out strings.Builder
			showChange(&out, policydoc.Doc{Version: 1}, policydoc.Doc{Version: 2}, tc.diff, true, 1, tc.headlines, tc.device)
			want := slices.Clone(tc.headlines)
			if tc.device != "" {
				want = append(want, tc.device)
			}
			lines := strings.Split(out.String(), "\n")
			if !slices.Equal(lines[:len(want)], want) || !strings.HasPrefix(lines[len(want)], "This policy expires ") {
				t.Errorf("the change prints\n%s\nwant the lines %q, and then the version line", out.String(), want)
			}
			if got := strings.Contains(out.String(), "widen access."); got != (tc.counted != "") || (got && !strings.HasSuffix(out.String(), tc.counted+"\n")) {
				t.Errorf("the change prints\n%s\nwant the count %q as its last line", out.String(), tc.counted)
			}
		})
	}
}
