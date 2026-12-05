package publish

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/kept"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func (f *coordinatorFake) callOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.order)
}

func (f *coordinatorFake) forgetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = nil
}

func keptWith(t *testing.T, n int) (*carryWorld, []string) {
	t.Helper()
	w := newKeptSignerCarryWorld(t)
	w.publishDown(t, "y\n")
	kept := w.keptChange(t)
	kept.Records = nil
	added := make([]string, n)
	for i := range added {
		added[i] = keyLineOf(t)
		rev := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: names.ScopeTenant, TS: uint64(i + 1), Add: bundle.NewList(bundle.Target{Key: added[i]})}
		kept.Records = append(kept.Records, changes.Record{Entry: w.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, w.mac)})
	}
	if err := writeChange(t.Context(), w.storeFile(), kept); err != nil {
		t.Fatal(err)
	}
	w.co.downPublish.Store(false)
	w.co.forgetCalls()
	return w, added
}

func refusing(id string) func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	return func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for _, e := range entries {
			result := &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
			if bundle.RecordID(e.GetObject()) == id {
				full := ownerv1.Refusal_REFUSAL_CAP
				result = &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &full}
			}
			resp.Results = append(resp.Results, result)
		}
		return resp, nil
	}
}

func TestEveryUploadPostsTheCarriedRecordsBeforeThePolicy(t *testing.T) {
	t.Parallel()
	keepFailsOnce := func(t *testing.T, w *carryWorld) error {
		change := w.keptChange(t)
		rev := bundle.Revocation{Tenant: tenant, Role: "owner", Scope: names.ScopeServerPrefix + "web1", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}
		carried := w.signedBy(t, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, rev, w.mac)
		change.Records = []changes.Record{{Entry: carried}}
		if err := writeChange(t.Context(), w.storeFile(), change); err != nil {
			t.Fatal(err)
		}
		keptFile := filepath.Join(w.paths.Owner, localstate.KeptFile)
		if err := os.WriteFile(keptFile, []byte("not a kept set\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := w.publish(t); err != nil {
			return err
		}
		if got := len(w.queued(t)); got != 1 {
			return fmt.Errorf("%d records are queued to keep after the publish whose keep failed, want the carried one", got)
		}
		if err := os.Remove(keptFile); err != nil {
			t.Fatal(err)
		}
		w.admin.In = strings.NewReader("y\n")
		if err := w.publish(t); err != nil {
			return fmt.Errorf("the publish after the kept set reads again: %w", err)
		}
		if !keptHolds(t, w.paths.Owner, carried) || len(w.queued(t)) != 0 {
			return errors.New("the publish after the kept set reads again does not move the carried record from the queue to the kept set")
		}
		return nil
	}
	tests := []struct {
		name    string
		records int
		send    func(t *testing.T, w *carryWorld) error
		want    []string
	}{
		{"tilism publish", 1, func(t *testing.T, w *carryWorld) error { return w.publish(t) }, []string{"records 1", "policy"}},
		{"the app form", 1, func(t *testing.T, w *carryWorld) error { _, err := w.publishApp(t, ""); return err }, []string{"records 1", "policy"}},
		{"17 records", 17, func(t *testing.T, w *carryWorld) error { return w.publish(t) }, []string{"records 16", "records 1", "policy"}},
		{"a record of web1's scope while the kept set does not read, and then once it does", 1, keepFailsOnce, []string{"records 1", "policy", "policy"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := keptWith(t, tc.records)
			if err := tc.send(t, w); err != nil {
				t.Fatalf("the upload: %v", err)
			}
			if got := w.co.callOrder(); !slices.Equal(got, tc.want) {
				t.Errorf("the coordination service was called %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAPublishThatSignsRecordsAgainIntoAFullPoolOfItsOwnPostsSaysSoFirst(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	w.ownerRecordsBy(t, w.lost, 2)
	w.keepsUntilFull(t, func(i int) kept.Record {
		obj := fmt.Appendf(nil, "this device's post %d", i)
		return kept.Record{ID: bundle.RecordID(obj), Scope: names.ScopeTenant, Posted: true, Namespace: bundle.NamespaceRevokeOwner, Object: obj}
	})
	w.out.Reset()
	w.publishDown(t, "y\ny\n")
	if said := w.out.String(); !strings.Contains(said, "The revocations that this device posted fill the room that it keeps them in") || len(w.keptChange(t).Records) == 0 {
		t.Errorf("the publish said\n%s\nand kept %d records, want the line of a full pool of this device's posts and the records signed", said, len(w.keptChange(t).Records))
	}
}

func TestARetryOfAKeptChangePostsItsRecordsAndSignsNothing(t *testing.T) {
	t.Parallel()
	w := newKeptSignerCarryWorld(t)
	w.ownerRecordsBy(t, w.lost, 2)
	w.co.forgetCalls()
	w.publishDown(t, "y\ny\n")
	n := len(w.keptChange(t).Records)
	if n == 0 {
		t.Fatal("the first run kept no record")
	}
	posted, signed := slices.Clone(w.co.posted), len(w.asked(t))
	w.co.downPublish.Store(false)
	if err := w.publish(t); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	records := fmt.Sprintf("records %d", n)
	if got, want := w.co.callOrder(), []string{records, records, "policy"}; !slices.Equal(got, want) {
		t.Errorf("the coordination service was called %v, want %v: the first run posts, the policy fails, and the retry posts the same records and then the policy", got, want)
	}
	if again := w.co.posted[len(posted):]; !slices.EqualFunc(again, posted, func(a, b *commonv1.Entry) bool {
		return bundle.RecordID(a.GetObject()) == bundle.RecordID(b.GetObject())
	}) {
		t.Errorf("the retry posted other records than the first run did")
	}
	if got := w.signedSince(t, signed); len(got) != 0 {
		t.Errorf("the retry asked the helper to sign %v, want nothing", got)
	}
}

func TestACarriedRecordThatIsNotStoredStopsThePublish(t *testing.T) {
	t.Parallel()
	down := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the store is down")
	}
	stored := &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
	extra := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{stored, stored}}, nil
	}
	tests := []struct {
		name    string
		records int
		answer  func(first string) func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error)
		want    string
		calls   []string
	}{
		{"a call that fails", 1, func(string) func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) { return down },
			"could not be posted", []string{"records 1"}},
		{"a wrong number of results", 1, func(string) func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) { return extra },
			"answered 2 results to 1 record", []string{"records 1"}},
		{"a refusal of the first of 17", 17, refusing, "--drop-refused-records", []string{"records 16", "records 1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, added := keptWith(t, tc.records)
			answer := tc.answer(bundle.RecordID(w.keptChange(t).Records[0].Entry.GetObject()))
			w.co.answerRecords.Store(&answer)
			err := w.publish(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the publish = %v, want an error saying %q", err, tc.want)
			}
			if got := w.co.callOrder(); !slices.Equal(got, tc.calls) {
				t.Errorf("the coordination service was called %v, want %v, and never the policy", got, tc.calls)
			}
			if kept := w.keptChange(t); len(kept.Records) != tc.records {
				t.Errorf("the kept change holds %d records, want all %d", len(kept.Records), tc.records)
			}
			says := w.out.String()
			if tc.records == 1 {
				if strings.Contains(says, " regains ") {
					t.Errorf("the output = %q, want no line of what a record carries, because none was refused", says)
				}
				return
			}
			first, other := fingerprintOf(added[0]), fingerprintOf(added[1])
			if !strings.Contains(says, "the key "+first+" regains every login it gives on every server of the tenant when this takes effect") || strings.Contains(says, other) {
				t.Errorf("the output = %q, want the refused record's entry, the key %s, and not the key %s of a record that was stored", says, first, other)
			}
		})
	}
}

func TestAKeptChangeThatNoLongerChainsPostsNoRecord(t *testing.T) {
	t.Parallel()
	w, _ := keptWith(t, 1)
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	if err := w.publish(t); err == nil || !strings.Contains(err.Error(), "can't be sent") {
		t.Fatalf("the publish = %v, want an error saying that the kept pair can't be sent", err)
	}
	if got := w.co.callOrder(); len(got) != 0 {
		t.Errorf("the coordination service was called %v, want nothing", got)
	}
}

func TestDropRefusedRecordsPublishesOnlyOnYes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		answers  string
		terminal bool
		want     string
		calls    []string
	}{
		{"an answer of no", "n\n", true, "not confirmed", []string{"records 2"}},
		{"an empty answer", "\n", true, "not confirmed", []string{"records 2"}},
		{"no terminal", "y\n", false, ErrNeedsTerminal.Error(), []string{"records 2"}},
		{"an answer of yes", "y\n", true, "", []string{"records 2", "policy"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, added := keptWith(t, 2)
			answer := refusing(bundle.RecordID(w.keptChange(t).Records[0].Entry.GetObject()))
			w.co.answerRecords.Store(&answer)
			var shown strings.Builder
			w.admin.Err = &shown
			w.admin.In, w.admin.Terminal = strings.NewReader(tc.answers), tc.terminal
			p := w.publisher()
			p.DropRefused = true
			err := p.Publish(t.Context())
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("the publish = %v, want an error saying %q, or none when it is empty", err, tc.want)
			}
			if want := regains(t, added[0], "every server of the tenant"); !strings.Contains(shown.String(), want) {
				t.Errorf("the owner read\n%s\nwant the refused record's line %q", shown.String(), want)
			}
			if got := w.co.callOrder(); !slices.Equal(got, tc.calls) {
				t.Errorf("the coordination service was called %v, want %v", got, tc.calls)
			}
		})
	}
}

func TestRefusedLinesNameWhatARecordCarries(t *testing.T) {
	t.Parallel()
	key := keyLineOf(t)
	target := bundle.RecordID([]byte("a record that the retire ends"))
	record := func(scope string, add []bundle.Target, retire ...string) []byte {
		_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{Tenant: tenant, Role: "owner", Scope: scope, TS: 1, Add: bundle.NewList(add...), Retire: bundle.NewList(retire...)})
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	tests := []struct {
		name string
		raw  []byte
		want []string
		err  bool
	}{
		{"an entry of tenant scope", record(names.ScopeTenant, []bundle.Target{{Key: key}}),
			[]string{"the key " + fingerprintOf(key) + " regains every login it gives on every server of the tenant when this takes effect"}, false},
		{"a retire of server scope", record(names.ScopeServerPrefix+"web1", nil, target),
			[]string{"The retire of the record " + target + " stops ending it on the server web1 when this takes effect"}, false},
		{"bytes that are no record", []byte("{}"), nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := refusedLines(changes.Record{Entry: &commonv1.Entry{Object: tc.raw}})
			if (err != nil) != tc.err || !slices.Equal(got, tc.want) {
				t.Errorf("refusedLines = %q, %v, want %q and an error: %v", got, err, tc.want, tc.err)
			}
		})
	}
}
