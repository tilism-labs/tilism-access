//go:build unix

package syncd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	hostsyncv1 "github.com/tilism-labs/tilism-access/pkg/proto/hostsync/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func listing(n int) func(context.Context, *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
	return func(context.Context, *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
		resp := &hostsyncv1.HostSyncServiceListPendingResponse{}
		for i := range n {
			resp.Requests = append(resp.Requests, &ownerv1.AccessRequest{
				Request: &commonv1.Signed{Payload: fmt.Appendf(nil, "request %d", i), Sig: fmt.Appendf(nil, "sig %d", i)},
				State:   ownerv1.RequestState_REQUEST_STATE_PENDING,
			})
		}
		return resp, nil
	}
}

func delegated(t *testing.T) (*fixture, *coordinator) {
	t.Helper()
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{7, []uint64{7}}.answer
	f.point(k)
	f.report("")
	f.held(spool.PolicyHeld{Version: 7, Hash: policyHash(policyDoc(7)), Head: 7})
	return f, k
}

func (f *fixture) inboxRequests() int {
	f.t.Helper()
	entries, err := os.ReadDir(f.path("inbox"))
	if err != nil {
		f.t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), spool.RequestPrefix) {
			n++
		}
	}
	return n
}

func (f *fixture) requests() []wire.Envelope {
	f.t.Helper()
	return slices.DeleteFunc(f.drained(), func(e wire.Envelope) bool { return e.Kind != wire.KindRequest })
}

func TestARoundListsNoRequestsForAHostWithNoDelegation(t *testing.T) {
	for _, c := range []struct {
		name string
		held *spool.PolicyHeld
	}{
		{"no policy.json", nil},
		{"gone", &spool.PolicyHeld{Version: 7, Gone: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.getPolicy = policyChain{head: 8, versions: []uint64{7, 8}}.answer
			k.listPending = listing(1)
			f.point(k)
			f.report("")
			if c.held != nil {
				f.held(*c.held)
			}
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			if n := len(k.listingRequests()); n != 0 {
				t.Errorf("%s: ListPending was called %d times; want 0", c.name, n)
			}
			if n := len(k.policyRequests()); n != 0 && c.held == nil {
				t.Errorf("%s: GetPolicy was called %d times; want 0", c.name, n)
			}
		})
	}
}

func TestTheRoundStagesEachPendingRequestOnce(t *testing.T) {
	f, k := delegated(t)
	k.listPending = listing(1)
	s, w := f.start()
	for _, c := range []struct {
		name  string
		aged  bool
		count int
	}{{"first", false, 1}, {"second", false, 0}, {"a round after resendAfter", true, 1}} {
		if c.aged {
			s.clearedAt = s.clearedAt.Add(-resendAfter)
		}
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		got := f.requests()
		if len(got) != c.count {
			t.Errorf("the %s round delivered %d request files; want %d", c.name, len(got), c.count)
		}
		for _, e := range got {
			if !bytes.Equal(e.Object, []byte("request 0")) || !slices.EqualFunc(e.Sigs, [][]byte{[]byte("sig 0")}, bytes.Equal) {
				t.Errorf("the %s round delivered the object %q and signatures %q; want the listing's", c.name, e.Object, e.Sigs)
			}
		}
	}
}

func TestARoundStagesAtMost32RequestsFromAPageOf100(t *testing.T) {
	f, k := delegated(t)
	k.listPending = listing(40)
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if got := f.inboxRequests(); got != wire.RequestFiles {
		t.Errorf("delivered %d request files; want %d", got, wire.RequestFiles)
	}
	f.drained()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if got := len(f.requests()); got != 40-wire.RequestFiles {
		t.Errorf("the second round delivered %d request files; want %d", got, 40-wire.RequestFiles)
	}
	asked := k.listingRequests()
	if len(asked) != 2 || asked[0].GetLimit() != ownerv1.MaxPage || asked[0].After != nil {
		t.Errorf("ListPending was asked %v; want 1 call a round with limit %d and no after", asked, ownerv1.MaxPage)
	}
}

func TestARoundReachesTheRequestsBehindThoseApplyKeepsRefusing(t *testing.T) {
	f, k := delegated(t)
	const listed = 100
	k.listPending = listing(listed)
	s, w := f.start()
	staged := map[string]bool{}
	for range (listed + wire.RequestFiles - 1) / wire.RequestFiles {
		s.clearedAt = s.clearedAt.Add(-resendAfter)
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		for _, e := range f.requests() {
			staged[string(e.Object)] = true
		}
	}
	if len(staged) != listed {
		t.Errorf("%d of %d listed requests were staged in %d rounds; want all", len(staged), listed, (listed+wire.RequestFiles-1)/wire.RequestFiles)
	}
}

func TestAListPendingFailureStagesNoRequestAndKeepsTheGrants(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(context.Context, *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error)
		call   time.Duration
	}{
		{"unauthenticated", func(context.Context, *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
			return nil, failWith(connect.CodeUnauthenticated)
		}, 0},
		{"not found", func(context.Context, *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
			return nil, failWith(connect.CodeNotFound)
		}, 0},
		{"a call timeout", func(ctx context.Context, _ *hostsyncv1.HostSyncServiceListPendingRequest) (*hostsyncv1.HostSyncServiceListPendingResponse, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, 300 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, k := delegated(t)
			fetches := 0
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				if fetches++; fetches == 1 {
					return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}, nil
				}
				return &hostsyncv1.FetchResponse{}, nil
			}
			k.listPending = c.answer
			s, w := f.start()
			s.t.backoff, s.t.maxBackoff = time.Minute, time.Minute
			if c.call > 0 {
				s.t.call = c.call
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatalf("round failed: %v", err)
			}
			if got := f.delivered(); !slices.Equal(got, []string{"grants"}) {
				t.Errorf("%s: delivered %q; want the grants document alone", c.name, got)
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatalf("round failed: %v", err)
			}
			if n := len(k.listingRequests()); n != 1 {
				t.Errorf("%s: ListPending was called %d times in 2 rounds; want 1", c.name, n)
			}
		})
	}
}
