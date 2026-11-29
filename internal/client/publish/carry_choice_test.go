package publish

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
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
	var documentsCap int64
	tests := []struct {
		name       string
		world      func(t *testing.T) (*carryWorld, []string)
		answers    string
		change     func(*Publisher)
		noTerminal bool
		asks       int
		keeps      bool
		wantErr    string
		says       string
	}{
		{"y keeps every item", lost, "y\ny\n", nil, false, 1, true, "", ""},
		{"no answer keeps every item", lost, "\ny\n", nil, false, 1, true, "", ""},
		{"n drops every item in 1 answer", lost, "n\ny\n", nil, false, 1, false, "", ""},
		{"an answer that is none of the 3 is no guess", lost, "maybe\ny\n", nil, false, 1, false, "is not an answer", ""},
		{"no terminal keeps every item and asks nothing", func(t *testing.T) (*carryWorld, []string) {
			w := newCarryWorldDropping(t, true, "lost")
			return w, w.ownerRecordsBy(t, w.lost, 2)
		}, "y\n", nil, true, 0, true, "", ""},
		{"a threshold above 1 carries nothing and asks nothing", func(t *testing.T) (*carryWorld, []string) {
			w, added := lost(t)
			w.requireTwo(t)
			return w, added
		}, "y\n", nil, false, 0, false, "", ""},
		{"a list that could not be judged carries nothing and asks nothing", lost, "y\n", func(p *Publisher) { p.listCapOverride = 1 }, false, 0, false, "", ""},
		{"the keep that production has off asks nothing and signs nothing again", lost, "y\n", func(p *Publisher) { p.keepsCarry = false }, false, 0, false, "", ""},
		{"records that the file of the change can't keep ask nothing and say so", func(t *testing.T) (*carryWorld, []string) {
			w, added := lost(t)
			c, err := w.compiled(t, func(p *Publisher) { p.keepsCarry = false })
			if err != nil {
				t.Fatal(err)
			}
			sizes := c.keptSizes()
			documentsCap = int64(sort.Search(1<<22, func(n int) bool { return changes.Fits(int64(n), sizes...) == nil }))
			if err := changes.Fits(documentsCap, sizes...); err != nil {
				t.Fatalf("no cap up to 4 MiB holds the documents: %v", err)
			}
			return w, added
		}, "y\n", func(p *Publisher) { p.maxChangeOverride = documentsCap }, false, 0, false, "",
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
	w := newKeptSignerCarryWorld(t)
	added := w.ownerRecordsBy(t, w.lost, 2)
	w.publishDown(t, "c\ny\nn\ny\n")
	var raws [][]byte
	for _, r := range w.keptChange(t).Records {
		raws = append(raws, r.Entry.GetObject())
	}
	if got := recordKeys(t, raws); !slices.Equal(got, added[:1]) {
		t.Errorf("the signed records add %v, want only the first item's %v and not the dropped %v", got, added[:1], added[1:])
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
	w := newKeptSignerCarryWorld(t)
	key := keyLineOf(t)
	for ts := uint64(1000); ts < 1002; ts++ {
		rev := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: "tenant", TS: ts, Add: bundle.NewList(bundle.Target{Key: key})}
		w.co.listed = append(w.co.listed, w.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, w.lost))
	}
	w.admin.In = strings.NewReader("c\ny\nn\ny\n")
	c, err := w.compiled(t)
	if err != nil {
		t.Fatal(err)
	}
	items := c.carry.carriedItems()
	if len(items) != 2 {
		t.Fatalf("the carry has %d items, want the 2 copies", len(items))
	}
	byTarget, err := c.carry.targetKeep()
	if err != nil {
		t.Fatal(err)
	}
	for i, it := range items {
		if got, want := c.carry.keep(it.id, it.retire, it.index), i == 0; got != want {
			t.Errorf("the owner's choice for copy %d = %v, want %v", i, got, want)
		}
		if !byTarget(it.id, it.retire, it.index) {
			t.Errorf("copy %d is not kept per target, though the other copy of the same entry is signed", i)
		}
	}
	if got := recordKeys(t, c.records); !slices.Equal(got, []string{key}) {
		t.Errorf("the records add %v, want the key once", got)
	}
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
