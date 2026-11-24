//go:build unix

package syncd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
)

func TestARoundStopsAtApplysPerRunCaps(t *testing.T) {
	record := func(i int) *commonv1.Entry { return &commonv1.Entry{Object: fmt.Appendf(nil, "record %d", i)} }
	for _, c := range []struct {
		name   string
		answer func(n int, req *hostsyncv1.FetchRequest) *hostsyncv1.FetchResponse
		files  int
		after  string
	}{
		{"16 files", func(_ int, req *hostsyncv1.FetchRequest) *hostsyncv1.FetchResponse {
			if req.AfterRecord != nil {
				return &hostsyncv1.FetchResponse{}
			}
			page := &hostsyncv1.Records{}
			for i := range 20 {
				page.Entries = append(page.Entries, record(i))
			}
			return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Records{Records: page}}
		}, wire.MaxFiles, bundle.RecordID(record(wire.MaxFiles - 1).Object)},
		{"8.5 MiB", func(n int, _ *hostsyncv1.FetchRequest) *hostsyncv1.FetchResponse {
			doc := &commonv1.Entry{Object: bytes.Repeat([]byte(strconv.Itoa(n%10)), 3<<20)}
			return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: doc}}
		}, 2, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			calls := 0
			k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				calls++
				return c.answer(calls, req), nil
			}
			f.point(k)
			f.report("")
			s, w := f.start()
			if e, err := s.round(t.Context(), w); e != endCap || err != nil {
				t.Fatalf("the round ended on %q, %v; want the cap", e, err)
			}
			if r := f.drain(); len(r.Items) != c.files || r.Unread != 0 {
				t.Fatalf("apply read %d files and removed %d unread; want %d and 0", len(r.Items), r.Unread, c.files)
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			fetches, _, _ := k.seen()
			if got := fetches[len(fetches)-1].GetAfterRecord(); got != c.after {
				t.Errorf("the next round asked after record %q, want %q", got, c.after)
			}
		})
	}
}

func TestDeliveryWaitsOutAMarkedApplyRunForAtMostItsCap(t *testing.T) {
	for _, c := range []struct {
		name  string
		wait  time.Duration
		clear time.Duration
	}{
		{"a run that ends", 10 * time.Second, 200 * time.Millisecond},
		{"a run that outlasts the cap", 200 * time.Millisecond, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				return proofAnswer("p"), nil
			}
			f.point(k)
			f.report("")
			f.status(true)
			s, w := f.start()
			s.t.applyWait = c.wait
			emptyAtEnd := make(chan bool, 1)
			if c.clear > 0 {
				go func() {
					time.Sleep(c.clear)
					names, _ := os.ReadDir(f.path("inbox"))
					emptyAtEnd <- len(names) == 0
					f.status(false)
				}()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := s.round(ctx, w); err != nil {
				t.Fatalf("the round gave %v", err)
			}
			if c.clear > 0 && !<-emptyAtEnd {
				t.Error("a file reached the inbox while the run was marked")
			}
			if r := f.drain(); len(r.Items) != 1 {
				t.Errorf("apply read %d files, want the proof", len(r.Items))
			}
		})
	}
}

func (f *fixture) status(running bool) {
	f.t.Helper()
	b, err := canon.Encode(&spool.Status{Running: running, Started: time.Now().Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.path(spool.StatusName), b, 0o644); err != nil { //nolint:gosec // G306: status.json is world-readable
		f.t.Fatal(err)
	}
}

func TestHoldFollowsAProofAndEachNonceGetsOneProof(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	answers := []*hostsyncv1.FetchResponse{{}, proofAnswer("first"), proofAnswer("second")}
	k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	f.point(k)
	f.report("")
	s, w := f.start()
	var read []wire.Envelope
	for range 3 {
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		read = append(read, f.drain().Items...)
	}
	fetches, _, _ := k.seen()
	for i, want := range []bool{false, false, true} {
		if fetches[i].GetHold() != want {
			t.Errorf("round %d asked with hold %v, want %v", i+1, fetches[i].GetHold(), want)
		}
	}
	if len(read) != 1 || string(read[0].Object) != "first" {
		t.Errorf("apply read %d files; want only the first proof", len(read))
	}
}

func TestAProofForAProvedNonceEndsARoundThatStagedEntriesOnNothing(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer []*hostsyncv1.FetchResponse
		end    end
		files  int
	}{
		{"a proof alone", []*hostsyncv1.FetchResponse{proofAnswer("p")}, endProof, 0},
		{"an entry and then a proof", []*hostsyncv1.FetchResponse{
			{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}, proofAnswer("p")}, endNothing, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			answers := append([]*hostsyncv1.FetchResponse{proofAnswer("p")}, c.answer...)
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				a := answers[0]
				answers = answers[1:]
				return a, nil
			}
			f.point(k)
			f.report("")
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			f.drain()
			if e, err := s.round(t.Context(), w); e != c.end || err != nil {
				t.Errorf("the second round ended on %q, %v; want %q", e, err, c.end)
			}
			if r := f.drain(); len(r.Items) != c.files {
				t.Errorf("apply read %d files after the second round, want %d", len(r.Items), c.files)
			}
		})
	}
}

func TestASecondRoundWritesNothingIntoTheInbox(t *testing.T) {
	grants := &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}
	records := &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Records{Records: &hostsyncv1.Records{
		Entries: []*commonv1.Entry{{Object: []byte("a record")}}}}}
	for _, c := range []struct {
		name    string
		entry   *hostsyncv1.FetchResponse
		drain   bool
		aged    bool
		fetches int
	}{
		{"the same entry and a proof for a proved nonce", grants, true, false, 4},
		{"the same records page again", records, true, false, 3},
		{"apply has not drained the first batch", grants, false, false, 2},
		{"the same entry again once resendAfter has passed, which a host that writes no report needs", grants, true, true, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			calls := 0
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				calls++
				if calls%2 == 1 {
					return c.entry, nil
				}
				return proofAnswer("p"), nil
			}
			f.point(k)
			f.report("")
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			first := 2
			if c.drain {
				first = 0
				if r := f.drain(); len(r.Items) != 2 {
					t.Fatalf("apply read %d files of the first round, want the document and the proof", len(r.Items))
				}
			}
			if c.aged {
				s.clearedAt = s.clearedAt.Add(-resendAfter)
				first = 1
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			if r := f.drain(); len(r.Items) != first {
				t.Errorf("apply read %d files after the second round, want %d", len(r.Items), first)
			}
			if fetches, _, _ := k.seen(); len(fetches) > c.fetches {
				t.Errorf("the coordinator had %d Fetch calls, want at most %d", len(fetches), c.fetches)
			}
		})
	}
}

func TestTheCoordinatorSeesSyncsOwnKeyAndItsTenant(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	f.point(k)
	f.report("")
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.keys) == 0 || !k.keys[0].Equal(s.key.Public()) {
		t.Errorf("the coordinator saw client keys %v, want sync's key", k.keys)
	}
	if len(k.tenants) == 0 || slices.ContainsFunc(k.tenants, func(h string) bool { return h != testTenant }) {
		t.Errorf("the coordinator saw tenants %q, want %s on every call", k.tenants, testTenant)
	}
}

func TestStartRefusesATenantThatIsNotAUUID(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	f.point(k)
	raw, err := os.ReadFile(f.path(spool.SyncConfigName))
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(testTenant), []byte("tenant-one"), 1)
	if err := os.WriteFile(f.path(spool.SyncConfigName), raw, 0o644); err != nil { //nolint:gosec // G306: sync.json is world-readable
		t.Fatal(err)
	}
	if _, _, err := start(f.config(), testTiming); !errors.Is(err, spool.ErrSyncConfig) {
		t.Errorf("start gave %v, want ErrSyncConfig", err)
	}
}

func TestARoundUsesTheSyncConfigThatApplyWroteLast(t *testing.T) {
	f := newFixture(t)
	first, second := newCoordinator(t), newCoordinator(t)
	f.point(first)
	f.report("")
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	f.point(second)
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := first.seen(); len(a) != 1 {
		t.Errorf("the first coordinator had %d calls, want 1", len(a))
	}
	if b, _, _ := second.seen(); len(b) != 1 {
		t.Errorf("the second coordinator had %d calls, want 1", len(b))
	}
	for _, k := range []*coordinator{first, second} {
		got, want := "", testTenant+" "+k.url+" "+k.pin
		if fetches, _, _ := k.seen(); len(fetches) > 0 {
			got = fetches[0].GetAudience()
		}
		if got != want {
			t.Errorf("the coordinator at %s got Fetch audience %q, want %q", k.url, got, want)
		}
	}
}
