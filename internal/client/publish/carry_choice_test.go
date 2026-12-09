package publish

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func recordAdds(t *testing.T, raw []byte) []string {
	t.Helper()
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, raw)
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := draft.DraftRevocation()
	var added []string
	for _, target := range rev.Add.All() {
		added = append(added, target.Key)
	}
	return added
}

func recordKeys(t *testing.T, raws [][]byte) []string {
	t.Helper()
	var added []string
	for _, raw := range raws {
		added = append(added, recordAdds(t, raw)...)
	}
	slices.Sort(added)
	return added
}

func (w *carryWorld) ownerRecordsBy(t *testing.T, signer ssh.Signer, n int) []string {
	t.Helper()
	records := make([]*commonv1.Entry, n)
	for i := range records {
		records[i] = w.ownerRecord(t, nil, signer)
	}
	slices.SortFunc(records, func(a, b *commonv1.Entry) int {
		return strings.Compare(bundle.RecordID(a.GetObject()), bundle.RecordID(b.GetObject()))
	})
	added := make([]string, n)
	for i, e := range records {
		adds := recordAdds(t, e.GetObject())
		if len(adds) != 1 {
			t.Fatalf("the record %s adds %d keys, want 1", bundle.RecordID(e.GetObject()), len(adds))
		}
		added[i] = adds[0]
	}
	return added
}

func (w *carryWorld) publishDown(t *testing.T, answers string) {
	t.Helper()
	w.co.downPublish.Store(true)
	w.admin.In = strings.NewReader(answers)
	if err := w.publish(t); err == nil {
		t.Fatal("the publish succeeded against a coordination service that takes no policy")
	}
}

func TestTheCarryChoice(t *testing.T) {
	t.Parallel()
	const question = "Keep the "
	lost := func(t *testing.T) (*carryWorld, []string) {
		w := newKeptSignerCarryWorld(t)
		return w, w.ownerRecordsBy(t, w.lost, 2)
	}
	capOf := func(sizes ...int) int64 {
		return int64(sort.Search(1<<22, func(n int) bool { return changes.Fits(int64(n), sizes...) == nil }))
	}
	capped := func(t *testing.T) (w *carryWorld, added []string, documents, records []int) {
		w, added = lost(t)
		c, err := w.compiled(t)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range c.carry.pairs {
			records = append(records, len(r))
		}
		return w, added, c.keptSizes(), records
	}
	grantsOut := func(capOut *int64) func(t *testing.T) (*carryWorld, []string) {
		return func(t *testing.T) (*carryWorld, []string) {
			w, added, documents, records := capped(t)
			*capOut = capOf(documents...)
			if changes.Fits(*capOut, slices.Concat(documents[:2], records)...) != nil || changes.Fits(*capOut, slices.Concat(documents, records)...) == nil {
				t.Fatalf("the records of %v bytes fit a cap of %d beside the documents of %v bytes, or don't fit it beside the policy and the key list", records, *capOut, documents)
			}
			return w, added
		}
	}
	var keptCap, droppedCap, policyCap int64
	rotated := func(t *testing.T) (*carryWorld, []string) {
		w := newKeptSignerCarryWorld(t)
		rev := bundle.Revocation{Tenant: tenant, Role: "narrowing", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{CA: w.caLine, ID: "build-7"})}
		w.co.listed = append(w.co.listed, w.signedBy(t, bundle.KindRevokeNarrowing, bundle.NamespaceRevokeNarrowing, rev, w.narrowing))
		next := keyLineOf(t)
		w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: w.co.coordKeys.Load().GetSyncKeys(), NarrowingKey: &next})
		return w, []string{""}
	}
	tests := []struct {
		name       string
		world      func(t *testing.T) (*carryWorld, []string)
		answers    string
		change     func(*Publisher)
		noTerminal bool
		asks       int
		keeps      bool
		noGrants   bool
		wantErr    string
		says       string
	}{
		{"y keeps every item", lost, "y\ny\n", nil, false, 1, true, false, "", ""},
		{"no answer keeps every item", lost, "\ny\n", nil, false, 1, true, false, "", ""},
		{"n drops every item in 1 answer", lost, "n\ny\n", nil, false, 1, false, false, "", ""},
		{"no answer to a rotation of the narrowing key far under the tenant's bound drops the narrowing key's items", rotated, "\ny\n", nil, false, 1, false, false, "", narrowingHeadline},
		{"k to a rotation of the narrowing key keeps the narrowing key's items", rotated, "k\ny\n", nil, false, 1, true, false, "", narrowingHeadline},
		{"an answer that is none of the 3 is no guess", lost, "maybe\ny\n", nil, false, 1, false, false, "is not an answer", ""},
		{"no terminal keeps every item and asks nothing", func(t *testing.T) (*carryWorld, []string) {
			w := newCarryWorldDropping(t, true, "lost")
			return w, w.ownerRecordsBy(t, w.lost, 2)
		}, "y\n", nil, true, 0, true, false, "", ""},
		{"a threshold above 1 carries nothing and asks nothing", func(t *testing.T) (*carryWorld, []string) {
			w, added := lost(t)
			w.requireTwo(t)
			return w, added
		}, "y\n", nil, false, 0, false, false, "", ""},
		{"a list that could not be judged carries nothing and asks nothing", lost, "y\n", func(p *Publisher) { p.listCapOverride = 1 }, false, 0, false, false, "", ""},
		{"records that fit the file of the change only without the grants documents are kept, and the documents are not", grantsOut(&keptCap),
			"y\ny\n", func(p *Publisher) { p.maxChangeOverride = keptCap }, false, 1, true, true, "", grantsNotKeptBeside},
		{"an answer that keeps no record keeps the grants documents that then fit", grantsOut(&droppedCap),
			"n\ny\n", func(p *Publisher) { p.maxChangeOverride = droppedCap }, false, 1, false, false, "", ""},
		{"records that the file of the change can't keep beside the policy alone ask nothing and say so", func(t *testing.T) (*carryWorld, []string) {
			w, added, documents, _ := capped(t)
			policyCap = capOf(documents[:2]...)
			return w, added
		}, "y\n", func(p *Publisher) { p.maxChangeOverride = policyCap }, false, 0, false, true, "",
			"This change signs none of the 2 revocations that it carries again, because the records that would are too large to keep with it"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, added := tc.world(t)
			w.admin.In = strings.NewReader(tc.answers)
			w.admin.Terminal = !tc.noTerminal
			w.out.Reset()
			var change []func(*Publisher)
			if tc.change != nil {
				change = append(change, tc.change)
			}
			c, err := w.compiled(t, change...)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("the compile = %v, want an error that says %q\n%s", err, tc.wantErr, w.out)
			}
			if asked := strings.Count(w.out.String(), question); asked != tc.asks {
				t.Errorf("the owner read %d questions that start %q, want %d\n%s", asked, question, tc.asks, w.out)
			}
			if !strings.Contains(w.out.String(), tc.says) {
				t.Errorf("the owner read\n%s\nwant a line that says %q", w.out, tc.says)
			}
			if c.overCap != tc.noGrants {
				t.Errorf("the file of the change leaves out the grants documents: %v, want %v", c.overCap, tc.noGrants)
			}
			var want []string
			if tc.keeps {
				want = slices.Sorted(slices.Values(added))
			}
			if got := recordKeys(t, c.records); !slices.Equal(got, want) {
				t.Errorf("the records add %v, want %v", got, want)
			}
		})
	}
}

func TestADroppedItemIsNotSigned(t *testing.T) {
	t.Parallel()
	both := []string{"db1", "web1"}
	first, second := bundle.Target{Key: keyLineOf(t)}, bundle.Target{Key: keyLineOf(t)}
	one := func(id string, target bundle.Target) bundle.DroppedRecord {
		return listed(id, "tenant", bundle.CaseNoSigner, both, nil, carriedOn(bundle.EntryVerdict{Target: target, Counts: true}, both...))
	}
	distinct := planOf(one("a", first), one("b", second))
	copies := planOf(one("a", first), one("b", first))
	tests := []struct {
		name    string
		plan    bundle.Plan
		answers string
		kept    []string
		signed  []bundle.Target
		wantErr string
	}{
		{"the owner keeps the first item and drops the second", distinct, "c\ny\nn\n", []string{"a"}, []bundle.Target{first}, ""},
		{"the owner drops the first item and keeps the second", distinct, "c\nn\ny\n", []string{"b"}, []bundle.Target{second}, ""},
		{"the owner answers none of y and n to the second item", distinct, "c\ny\nmaybe\n", []string{"a", "b"}, []bundle.Target{first, second}, "is not an answer"},
		{"the owner keeps the first of 2 copies of a target and drops the second", copies, "c\ny\nn\n", []string{"a"}, []bundle.Target{first}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan := tc.plan
			c := listedCarry(plan, nil, "owner")
			servingPlan(c)
			c.offered = c.carriedItems()
			if len(c.offered) != len(plan.Records) {
				t.Fatalf("the plan offers %d items, want 1 for each of its %d listed records", len(c.offered), len(plan.Records))
			}
			c.keep = keepEvery(c.offered)
			var asked strings.Builder
			p := Publisher{Admin: keys.Admin{Terminal: true, In: strings.NewReader(tc.answers), Err: &asked}}
			if err := p.carryChoice(c, policydoc.Doc{}); (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("carryChoice = %v, want an error that says %q\n%s", err, tc.wantErr, &asked)
			}
			var kept []string
			for _, it := range c.offered {
				if c.keep(it.id, it.retire, it.index) {
					kept = append(kept, it.id)
				}
			}
			if !slices.Equal(kept, tc.kept) {
				t.Errorf("the keep holds the items of the records %v, want %v", kept, tc.kept)
			}
			packed, err := bundle.PackCarry(tenant, plan, c.keep, 1, func(string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			for _, target := range []bundle.Target{first, second} {
				want := 0
				if slices.Contains(tc.signed, target) {
					want = 1
				}
				if got := signsOf(packed, target); got != want {
					t.Errorf("the records sign %s %d times, want %d", target.Key, got, want)
				}
			}
		})
	}
}

func TestAnAnswerThatDropsItemsShowsWhatNowLapses(t *testing.T) {
	t.Parallel()
	const question = "Keep the 2 revocations that this change signs again?"
	tests := []struct {
		name    string
		answers string
		kept    int
	}{
		{"n drops both", "n\ny\n", 0},
		{"c drops the second", "c\ny\nn\ny\n", 1},
		{"y keeps both and adds nothing", "y\ny\n", -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeptSignerCarryWorld(t)
			w.ownerRecordsBy(t, w.lost, 2)
			w.admin.In = strings.NewReader(tc.answers)
			w.out.Reset()
			if _, err := w.compiled(t); err != nil {
				t.Fatal(err)
			}
			_, after, ok := strings.Cut(w.out.String(), question)
			if !ok {
				t.Fatalf("the owner read\n%s\nwant the question %q", w.out, question)
			}
			regains, count := strings.Count(after, " regains "), strings.Contains(after, "It keeps ")
			if tc.kept < 0 {
				if regains > 0 || count {
					t.Errorf("after the answer the owner read\n%s\nwant no headline and no count", after)
				}
				return
			}
			if want := fmt.Sprintf("It keeps %d revocation", tc.kept); regains != 2-tc.kept || !strings.Contains(after, want) {
				t.Errorf("after the answer the owner read\n%s\nwant %d headlines of what regains access and a count that starts %q", after, 2-tc.kept, want)
			}
		})
	}
}

func TestAProductionPublisherOffersToKeepTheCarriedRevocations(t *testing.T) {
	t.Parallel()
	w := newCarryWorldDropping(t, true, "lost")
	w.ownerRecordsBy(t, w.lost, 1)
	w.helper.set(t, signertest.StateEnv, t.TempDir())
	w.admin.In = strings.NewReader("y\n")
	w.out.Reset()
	before, posted := len(w.asked(t)), len(w.co.posted)
	if err := (Publisher{Admin: w.admin, Life: w.life, Verifier: w.verifier}).Publish(t.Context()); err != nil {
		t.Fatalf("the publish: %v\n%s", err, w.out)
	}
	if !strings.Contains(w.out.String(), "Keep the 1 revocation that this change signs again?") {
		t.Errorf("the owner read\n%s\nwant the question of what the carry keeps", w.out)
	}
	if asked := w.asked(t); len(asked) != before+1 || asked[before] != "sign-publish" {
		t.Errorf("the helper was asked %v, of which the publish's are those after the first %d, want 1 sign-publish that signs the record with the pair", asked, before)
	}
	if got := len(w.co.posted) - posted; got != 1 {
		t.Errorf("the publish posted %d records, want the 1 that keeps the carried revocation", got)
	}
}

func TestARecordThatFailsAfterTheFollowOnLeavesThePairForTheRerun(t *testing.T) {
	t.Parallel()
	w := newCarryWorldDropping(t, true, "lost")
	w.ownerRecordsBy(t, w.lost, 1)
	_, hostKey := ed25519Signer(t)
	if err := hosts.Save(w.paths.Owner, hosts.Hosts{"web1": {Key: hostKey, ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}}); err != nil {
		t.Fatal(err)
	}
	w.helper.set(t, signertest.FaultEnv, signertest.FaultNoRecord)
	before, head := len(w.asked(t)), w.state(t).Head.Version
	if err := w.publish(t); !errors.Is(err, signer.ErrRecordUnsupported) {
		t.Fatalf("the publish = %v, want %v", err, signer.ErrRecordUnsupported)
	}
	want := []string{"sign-host-certs", "sign-publish", "sign-record"}
	if asked := w.asked(t); len(asked) != before+len(want) || !slices.Equal(asked[before:], want) {
		t.Errorf("the helper was asked %v, of which the publish's are those after the first %d, want %v", asked, before, want)
	}
	if kept := w.keptChange(t); kept.Pair.GetPolicy() == nil || len(kept.Records) != 0 {
		t.Fatalf("the kept change holds a policy: %v, and %d records, want the signed pair and none", kept.Pair.GetPolicy() != nil, len(kept.Records))
	}
	before = len(w.asked(t))
	if err := w.publish(t); err != nil {
		t.Fatalf("the rerun: %v", err)
	}
	for i, call := range w.asked(t) {
		if i >= before && (call == "sign-publish" || call == "sign-host-certs") {
			t.Errorf("the rerun asked the helper for %s, want no policy signed again", call)
		}
	}
	if v := w.state(t).Head.Version; v != head+1 {
		t.Errorf("the head is version %d, want the kept pair's %d", v, head+1)
	}
}

func TestTheCarriedRecordsAreKeptWithThePairBeforeAnythingIsSent(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	added := w.ownerRecordsBy(t, w.lost, 2)
	w.ownerRecord(t, []string{bundle.RecordID(w.record(t, "agent", "", w.read).GetObject())}, w.phone)
	w.publishDown(t, "y\ny\n")
	kept := w.keptChange(t)
	if len(kept.Records) == 0 {
		t.Fatal("the file that keeps the pair keeps no record")
	}
	var raws [][]byte
	for _, r := range kept.Records {
		raws = append(raws, r.Entry.GetObject())
		if len(r.Entry.GetSigs()) != 1 {
			t.Fatalf("a kept record has %d signatures, want 1", len(r.Entry.GetSigs()))
		}
		if _, err := sshsig.Verify([]ssh.PublicKey{signertest.PublicKey()}, bundle.NamespaceRevokeOwner, r.Entry.GetObject(), r.Entry.GetSigs()[0]); err != nil {
			t.Errorf("a kept record's signature does not verify under the key that signs the policy: %v", err)
		}
	}
	if got, want := recordKeys(t, raws), slices.Sorted(slices.Values(added)); !slices.Equal(got, want) {
		t.Errorf("the kept records add %v, want %v", got, want)
	}
}

func TestACarriedRecordThatCheckCarryRefusesIsNeverSigned(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	w.ownerRecordsBy(t, w.lost, 1)
	c, err := w.carried(t)
	if err != nil {
		t.Fatal(err)
	}
	withExtra := func(tenantID string, plan bundle.Plan, keep keepFunc, ts uint64, taken func(string) bool) ([]bundle.Revocation, error) {
		out, err := bundle.PackCarry(tenantID, plan, keep, ts, taken)
		return append(out, bundle.Revocation{Tenant: tenantID, Role: "owner", Scope: "tenant", TS: ts, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}), err
	}
	if _, err := w.publisher().packCarry(c, withExtra); !errors.Is(err, bundle.ErrInvalid) || !strings.Contains(err.Error(), "nothing was signed") {
		t.Errorf("packCarry = %v, want a refusal of CheckCarry, which wraps %v, that says nothing was signed", err, bundle.ErrInvalid)
	}
}

// No carried record has the ID of a record that the carry read: carrying a listed record whole would copy it byte for byte, so
// the carried record moves its `ts` up.
func TestACarriedRecordNeverHasTheIDOfAListedRecord(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	now := uint64(w.admin.Now().Unix()) //nolint:gosec // G115: the clock is after 1970
	listed := w.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, bundle.Revocation{
		Tenant: tenant, Role: "owner", Scope: "tenant", TS: now, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)}),
	}, w.lost)
	w.co.listed = append(w.co.listed, listed)
	c, err := w.compiled(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.records) != 1 {
		t.Fatalf("the publish packs %d records, want 1", len(c.records))
	}
	if id := bundle.RecordID(c.records[0]); id == bundle.RecordID(listed.GetObject()) {
		t.Errorf("the carried record has the ID %s of the listed record that it copies", id)
	}
}

func TestATargetThatOneCopyKeepsIsKeptInBothCopies(t *testing.T) {
	t.Parallel()
	both := []string{"db1", "web1"}
	same, other := bundle.Target{Key: keyLineOf(t)}, bundle.Target{Key: keyLineOf(t)}
	carriedCopy := func(id string, target bundle.Target) bundle.DroppedRecord {
		return listed(id, "tenant", bundle.CaseNoSigner, both, nil, carriedOn(bundle.EntryVerdict{Target: target, Counts: true}, both...))
	}
	tests := []struct {
		name   string
		second bundle.Target
		keep   []int
		want   []bool
		signed int
	}{
		{"the owner keeps the copy of the first record", same, []int{0}, []bool{true, true}, 1},
		{"the owner keeps the copy of the second record", same, []int{1}, []bool{true, true}, 1},
		{"the owner keeps neither copy", same, nil, []bool{false, false}, 0},
		{"the owner keeps the entry of another target in the first record", other, []int{0}, []bool{true, false}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan := planOf(carriedCopy("a", same), carriedCopy("b", tc.second))
			c := listedCarry(plan, nil, "owner")
			var kept []carriedItem
			for _, i := range tc.keep {
				kept = append(kept, carriedItem{id: plan.Records[i].ID})
			}
			c.keep = keepEvery(kept)
			byTarget, err := c.targetKeep()
			if err != nil {
				t.Fatal(err)
			}
			for i, rec := range plan.Records {
				if got := byTarget(rec.ID, false, 0).kept; got != tc.want[i] {
					t.Errorf("record %s is kept per target = %v, want %v", rec.ID, got, tc.want[i])
				}
			}
			packed, err := bundle.PackCarry(tenant, plan, c.keep, 1, func(string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			if got := signsOf(packed, same); got != tc.signed {
				t.Errorf("the owner's records sign the target %d times, want %d", got, tc.signed)
			}
		})
	}
}

func signsOf(revocations []bundle.Revocation, target bundle.Target) int {
	n := 0
	for _, r := range revocations {
		for _, added := range r.Add.All() {
			if added == target {
				n++
			}
		}
	}
	return n
}

func TestTheRequestListsTheRecordsInPlanOrder(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	// The named record sorts below every listed one, so the coordinator's order is not the plan's. A try gets that order with
	// odds of 1 in 4, so 64 tries all miss it about once in 10^8 runs.
	var named *commonv1.Entry
	var listed []*commonv1.Entry
	for try := 0; ; try++ {
		if try == 64 {
			t.Fatal("no try gave a named record that sorts below the 3 listed ones")
		}
		kept := len(w.co.listed)
		named = w.record(t, "agent", "", w.read)
		listed = []*commonv1.Entry{w.ownerRecord(t, nil, w.lost), w.ownerRecord(t, nil, w.lost), w.ownerRecord(t, []string{bundle.RecordID(named.GetObject())}, w.lost)}
		if !slices.ContainsFunc(listed, func(e *commonv1.Entry) bool {
			return bundle.RecordID(e.GetObject()) < bundle.RecordID(named.GetObject())
		}) {
			break
		}
		w.co.listed = w.co.listed[:kept]
	}
	w.ownerRecord(t, []string{bundle.RecordID(w.record(t, "agent", "", w.read).GetObject())}, w.phone)
	c, err := w.carried(t)
	if err != nil {
		t.Fatal(err)
	}
	want := append(idsOf(listed...), bundle.RecordID(named.GetObject()))
	if got := c.requestedIDs(); !slices.Equal(got, want) {
		t.Errorf("the request's entries are %v, want the listed records in order and then the one that a retire names: %v", got, want)
	}
}
