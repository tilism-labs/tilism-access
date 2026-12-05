package publish

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/secretstore/secretstoretest"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (*world) heldNamespace(t *testing.T, sigs [][]byte) string {
	t.Helper()
	if len(sigs) != 1 {
		t.Fatalf("the held record has %d signatures, want 1", len(sigs))
	}
	ns, err := sshsig.Namespace(sigs[0])
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func blockHeldStore(t *testing.T, w *world) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(w.paths.Owner, "held"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) readKeyStore(t *testing.T) *secretstoretest.Fake {
	t.Helper()
	store, ok := w.admin.Stores.(*secretstoretest.Fake)
	if !ok {
		t.Fatalf("the read key's store is a %T, want the fake of the tests", w.admin.Stores)
	}
	return store
}

func (w *world) unposted(t *testing.T) []held.Record {
	t.Helper()
	recs, skipped, err := held.Unposted(w.paths.Owner, tenant)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("Unposted = %d records, skipped %v, %v", len(recs), skipped, err)
	}
	return recs
}

func (w *world) queued(t *testing.T) []held.Record {
	t.Helper()
	recs, skipped, err := held.Queued(w.paths.Owner, tenant)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("Queued = %d records, skipped %v, %v", len(recs), skipped, err)
	}
	return recs
}

func (w *world) policyYAML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (w *world) holdOwnerRecord(t *testing.T, ts uint64) *commonv1.Entry {
	t.Helper()
	_, raw, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, bundle.Revocation{
		Tenant: tenant, Role: "owner", Scope: "tenant", TS: ts, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(enroltest.NewSigner(t), bundle.NamespaceRevokeOwner, raw)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}}
	if err := held.KeepRecord(w.paths.Owner, e); err != nil {
		t.Fatal(err)
	}
	return e
}

func followedWorld(t *testing.T, edit ...func(*policydoc.Doc)) *revokeWorld {
	t.Helper()
	w := newRevokeWorld(t, edit...)
	if err := w.publisher().RevokeAgent(t.Context(), "nobody"); err == nil || !strings.Contains(err.Error(), "has no agent") {
		t.Fatalf("the follow: RevokeAgent = %v, want a refusal that follows the head and signs nothing", err)
	}
	return w
}

func TestAnOfflineRevocationAsksTheCoordinationServiceNothing(t *testing.T) {
	t.Parallel()
	w := followedWorld(t)
	store := w.readKeyStore(t)
	store.OpenErr = errors.New("the read key is locked")
	calls, opens := w.co.calls.Load(), store.Opens()
	err := w.publisher().RevokeAgentOffline(t.Context(), botName)
	if !errors.Is(err, ErrRecordHeld) {
		t.Fatalf("RevokeAgentOffline = %v, want %v", err, ErrRecordHeld)
	}
	if got := w.co.calls.Load() - calls; got != 0 {
		t.Errorf("the service was called %d times, want none", got)
	}
	if got := store.Opens() - opens; got != 0 {
		t.Errorf("the read key was opened %d times, want none", got)
	}
	if len(w.unposted(t)) != 1 {
		t.Error("the record is not held")
	}
}

func TestAnOfflineRevocationRefusesWhatItCannotSignFor(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		agent string
		spoil func(t *testing.T, w *revokeWorld)
		says  string
	}{
		{"no stored head", botName, func(t *testing.T, w *revokeWorld) { w.dropFollowerRecord(t) }, "has not stored a verified policy"},
		{"a damaged record", botName, func(t *testing.T, w *revokeWorld) { w.putFollowerRecord(t, []byte("not a record")) }, "can't be read"},
		{"a head that has lapsed", botName, func(t *testing.T, w *revokeWorld) {
			w.admin.Now = func() time.Time { return time.Unix(w.headDoc(t).Expires+1, 0) }
		}, "tilism publish --republish"},
		{"a state 1 version ahead", botName, func(t *testing.T, w *revokeWorld) {
			w.setState(t, func(s *keys.State) { s.Head.Version++ })
		}, "Run tilism login"},
		{"the same version with another hash", botName, func(t *testing.T, w *revokeWorld) {
			w.setState(t, func(s *keys.State) { s.Head.Hash = "sha256:" + strings.Repeat("a", 64) })
		}, "Run tilism login"},
		{"a record ahead of the state", botName, func(t *testing.T, w *revokeWorld) {
			w.setState(t, func(s *keys.State) { s.Head.Version-- })
		}, "Run tilism login"},
		{"an agent that the head lacks", "nobody", func(*testing.T, *revokeWorld) {}, "has no agent"},
		{"every signing key that the head dropped", botName, func(t *testing.T, w *revokeWorld) {
			w.phonePublishes(t, func(d *policydoc.Doc) {
				withoutAdmin(d, "mac")
				withoutAdmin(d, "backup-1")
				withoutAdmin(d, "backup-2")
			})
			if err := w.publisher().RevokeAgent(t.Context(), "nobody"); err == nil || !strings.Contains(err.Error(), "has no agent") {
				t.Fatalf("the follow: RevokeAgent = %v", err)
			}
		}, "none of this device's admin keys can sign here"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := followedWorld(t)
			tc.spoil(t, w)
			asked := w.asked(t)
			err := w.publisher().RevokeAgentOffline(t.Context(), tc.agent)
			if err == nil || errors.Is(err, ErrRecordHeld) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("RevokeAgentOffline = %v, want a refusal that says %q", err, tc.says)
			}
			if got := w.asked(t); !slices.Equal(got, asked) {
				t.Errorf("the helper was asked %v after the refusal, want %v: nothing is signed", got, asked)
			}
			if _, err := os.Lstat(filepath.Join(w.paths.Owner, "held")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the store of held records exists after the refusal: %v", err)
			}
			if w.policyYAML(t) != w.original {
				t.Errorf("policy.yaml changed:\n%s", w.policyYAML(t))
			}
		})
	}
}

func TestAnOfflineRevocationSignsAnOwnerRecordUnderTheStoredHead(t *testing.T) {
	t.Parallel()
	w := followedWorld(t)
	head, err := w.publisher().StateHead(t.Context(), w.paths, w.state(t))
	if err != nil {
		t.Fatal(err)
	}
	asked := w.asked(t)
	if err := w.publisher().RevokeAgentOffline(t.Context(), botName); !errors.Is(err, ErrRecordHeld) {
		t.Fatalf("RevokeAgentOffline = %v, want %v", err, ErrRecordHeld)
	}
	if got := w.asked(t); len(got) != len(asked)+1 {
		t.Errorf("the helper was asked %v after %v, want 1 touch more", got, asked)
	}
	recs := w.unposted(t)
	if len(recs) != 1 {
		t.Fatalf("%d records are held, want 1", len(recs))
	}
	env, err := wire.Parse(recs[0].Line)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, env.Object)
	if err != nil {
		t.Fatalf("the held record is no owner record: %v", err)
	}
	got, _ := draft.DraftRevocation()
	want, err := agentRevocation(head.Doc(), botName, w.now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != "owner" || got.Scope != "tenant" || got.Tenant != head.Doc().Tenant || !slices.Equal(targets(got), targets(want)) {
		t.Errorf("the record is %+v, want an owner record of the tenant with the entries %+v", got, targets(want))
	}
	if ns := w.heldNamespace(t, env.Sigs); ns != bundle.NamespaceRevokeOwner {
		t.Errorf("the record is signed in %q, want %q", ns, bundle.NamespaceRevokeOwner)
	}
}

func TestARevocationThatCannotBeKeptSaysNothingWasRevoked(t *testing.T) {
	t.Parallel()
	w := followedWorld(t)
	blockHeldStore(t, w.world)
	err := w.publisher().RevokeAgentOffline(t.Context(), botName)
	if err == nil || errors.Is(err, ErrRecordHeld) || !strings.Contains(err.Error(), "nothing was revoked") {
		t.Fatalf("RevokeAgentOffline = %v, want an error that says nothing was revoked", err)
	}
	if w.policyYAML(t) != w.original {
		t.Errorf("policy.yaml changed:\n%s", w.policyYAML(t))
	}
}

func TestAHeldRevocationSaysHeldAndIsNeverReportedAsRevoked(t *testing.T) {
	t.Parallel()
	fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the store is down")
	}
	tests := []struct {
		name    string
		offline bool
		waits   bool
	}{
		{"offline", true, false},
		{"offline beside a change that waits", true, true},
		{"an online post that failed", false, false},
		{"an online post that failed beside a change that waits", false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var w *revokeWorld
			if tc.waits {
				w = followedWorld(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
				w.admin.In = strings.NewReader("y\n")
				w.writePolicy(t, w.original+"break_glass: ["+emergencyKey(t)+"]\n")
				if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
					t.Fatalf("the change that needs 2 keys: publish = %v, want %v", err, ErrChangeWaits)
				}
				w.writePolicy(t, w.original)
			} else {
				w = followedWorld(t)
			}
			w.co.answerRecords.Store(&fail)
			requests, already := len(w.co.requests), w.out.Len()
			var err error
			if tc.offline {
				err = w.publisher().RevokeAgentOffline(t.Context(), botName)
			} else {
				err = w.publisher().RevokeAgent(t.Context(), botName)
			}
			if !errors.Is(err, ErrRecordHeld) {
				t.Fatalf("the revoke = %v, want %v", err, ErrRecordHeld)
			}
			said := err.Error() + w.out.String()[already:]
			for _, word := range []string{"Posted", "revoked", "applied"} {
				if strings.Contains(said, word) {
					t.Errorf("the owner was told %q, which says %q of a record that is only held", said, word)
				}
			}
			for _, want := range []string{"is held on this device", "tilism host push delivers it", "tilism publish sends it"} {
				if !strings.Contains(said, want) {
					t.Errorf("the owner was told %q, want it to say %q", said, want)
				}
			}
			if after := strings.Contains(err.Error(), "after the change that waits"); after != tc.waits {
				t.Errorf("the error says the removal waits for a change = %v, want %v: %v", after, tc.waits, err)
			}
			if strings.Contains(w.policyYAML(t), botName+":") || len(w.co.requests) != requests {
				t.Errorf("policy.yaml is\n%s\nand %d policies were sent after %d, want a file without the agent and none sent", w.policyYAML(t), len(w.co.requests), requests)
			}
			if len(w.unposted(t)) != 1 {
				t.Errorf("%d records are unposted, want 1", len(w.unposted(t)))
			}
		})
	}
}

func TestAnOnlineRevocationWhoseFollowFailsNamesOfflineAndSignsNothing(t *testing.T) {
	t.Parallel()
	w := followedWorld(t)
	w.co.down.Store(true)
	asked := w.asked(t)
	err := w.publisher().RevokeAgent(t.Context(), botName)
	if err == nil || errors.Is(err, ErrRecordHeld) || !strings.Contains(err.Error(), `tilism agent revoke "bot" --offline signs it on this device`) {
		t.Fatalf("RevokeAgent = %v, want a refusal that names --offline", err)
	}
	if got := w.asked(t); !slices.Equal(got, asked) || len(w.unposted(t)) != 0 || w.policyYAML(t) != w.original {
		t.Errorf("the helper was asked %v (before: %v), %d records are held, and policy.yaml is\n%s\nwant nothing signed, held or edited", got, asked, len(w.unposted(t)), w.policyYAML(t))
	}
	if err := w.publisher().RevokeCert(t.Context(), 1201); err == nil || strings.Contains(err.Error(), "--offline") {
		t.Errorf("RevokeCert = %v, want a failure without a word of --offline, which only agent revoke has", err)
	}
}

func TestAPublishPostsHeldRecordsFirstAndSettlesThem(t *testing.T) {
	t.Parallel()
	refusedQuorum := ownerv1.Refusal_REFUSAL_QUORUM
	answer := func(w *world, verdict ownerv1.UploadVerdict, refusal *ownerv1.Refusal) {
		f := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
			resp := &ownerv1.OwnerServicePostRecordsResponse{}
			for range entries {
				resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: verdict, Refusal: refusal})
			}
			return resp, nil
		}
		w.co.answerRecords.Store(&f)
	}
	tests := []struct {
		name     string
		held     int
		serve    func(w *world)
		calls    []int
		unposted int
		says     string
		keptBack bool
	}{
		{"stored", 3, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil) }, []int{3}, 0, "", false},
		{"stored while the kept set does not read", 2, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil) }, []int{2}, 0,
			"so it holds them and the next tilism status or tilism publish adds them", true},
		{"stored while neither the kept set nor its queue takes them", 2, func(w *world) {
			answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil)
			for _, path := range []string{filepath.Join(w.paths.Owner, localstate.KeptFile), filepath.Join(w.paths.Owner, "held", "keeping")} {
				_ = os.WriteFile(path, []byte("not a kept set or a directory\n"), 0o600)
			}
		}, []int{2}, 2, "nor hold them to add later, so tilism publish posts again those that it holds", false},
		{"a duplicate of what a run that did not settle posted", 1, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_DUPLICATE, nil) }, []int{1}, 0, "", false},
		{"a refusal", 2, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, &refusedQuorum) }, []int{2}, 0,
			"refused the revocation that this device held", false},
		{"a call that fails", 3, func(w *world) {
			f := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				return nil, errors.New("the store is down")
			}
			w.co.answerRecords.Store(&f)
		}, []int{3}, 3, "could not post the revocations that this device holds", false},
		{"17 records take 2 calls", 17, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil) }, []int{16, 1}, 0, "", false},
		{"257 records leave 1 for the next publish", 257, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil) },
			slices.Repeat([]int{16}, 16), 1, "1 held revocation waits for the next publish", false},
		{"258 records leave 2 for the next publish", 258, func(w *world) { answer(w, ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, nil) },
			slices.Repeat([]int{16}, 16), 2, "2 held revocations wait for the next publish", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			posts := make([]*commonv1.Entry, tc.held)
			for ts := range posts {
				posts[ts] = w.holdOwnerRecord(t, uint64(ts+1))
			}
			keptFile := filepath.Join(w.paths.Owner, localstate.KeptFile)
			if tc.keptBack {
				if err := os.WriteFile(keptFile, []byte("not a kept set\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var mu sync.Mutex
			var sizes []int
			tc.serve(w)
			inner := *w.co.answerRecords.Load()
			counted := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				mu.Lock()
				sizes = append(sizes, len(entries))
				mu.Unlock()
				return inner(entries)
			}
			w.co.answerRecords.Store(&counted)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish: %v", err)
			}
			if !slices.Equal(sizes, tc.calls) {
				t.Errorf("the service saw calls of %v records, want %v", sizes, tc.calls)
			}
			if got := len(w.unposted(t)); got != tc.unposted {
				t.Errorf("%d records are unposted, want %d", got, tc.unposted)
			}
			if tc.says != "" && !strings.Contains(w.out.String(), tc.says) {
				t.Errorf("the owner was told:\n%s\nwant a line with %q", w.out, tc.says)
			}
			if c, _, err := held.Load(w.paths.Owner, tenant, "web1"); err != nil || len(c.Records) != min(tc.held, 256) {
				t.Errorf("Load has %d records (%v), want the %d held that a push sends: a verdict never drops a record", len(c.Records), err, min(tc.held, 256))
			}
			if !tc.keptBack {
				return
			}
			if got := len(w.queued(t)); got != tc.held {
				t.Errorf("%d records are queued to keep, want %d", got, tc.held)
			}
			if err := os.Remove(keptFile); err != nil {
				t.Fatal(err)
			}
			if err := w.publish(t); err != nil {
				t.Fatalf("the publish after the kept set reads again: %v", err)
			}
			if got := len(w.queued(t)); got != 0 {
				t.Errorf("%d records are queued to keep after the publish that keeps them, want 0", got)
			}
			for i, e := range posts {
				if !keptHolds(t, w.paths.Owner, e) {
					t.Errorf("the kept set lacks held record %d after the publish that keeps the queue", i)
				}
			}
		})
	}
}

func TestAPublishPostsTheOldestHeldRecordsFirst(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	for ts := range 17 {
		w.holdOwnerRecord(t, uint64(100-ts))
	}
	if err := w.publish(t); err != nil {
		t.Fatal(err)
	}
	first := make([]uint64, 0, 16)
	for _, e := range w.co.posted[:16] {
		d, err := bundle.ParseDraft(bundle.KindRevokeOwner, e.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		rev, _ := d.DraftRevocation()
		first = append(first, rev.TS)
	}
	if !slices.IsSorted(first) || first[0] != 84 || first[15] != 99 {
		t.Errorf("the first call held the records at ts %v, want the oldest 84 to 99 in order", first)
	}
}

func TestARevocationHeldAfterAFailedPostIsPostedByThePublishThatFollows(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the store is down")
	}
	w.co.answerRecords.Store(&fail)
	if err := w.publisher().RevokeAgent(t.Context(), botName); !errors.Is(err, ErrRecordHeld) {
		t.Fatalf("RevokeAgent = %v, want %v", err, ErrRecordHeld)
	}
	w.co.answerRecords.Store(nil)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if got := len(w.unposted(t)); got != 0 {
		t.Errorf("%d records are unposted after the publish", got)
	}
	if _, held := w.headDoc(t).Agents.Get(botName); held {
		t.Error("the head still holds the agent")
	}
	if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a signed pair waits after the publish: %v", err)
	}
}
