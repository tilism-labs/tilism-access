//go:build unix

package syncd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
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
)

func policyDoc(v uint64) []byte { return fmt.Appendf(nil, "policy document %d", v) }

func policyHash(doc []byte) string {
	sum := sha256.Sum256(doc)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type policyChain struct {
	head     uint64
	versions []uint64
}

func (c policyChain) answer(_ context.Context, req *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
	if req.GetVersion() > c.head || !slices.Contains(c.versions, req.GetVersion()) {
		return nil, failWith(connect.CodeNotFound)
	}
	doc := policyDoc(req.GetVersion())
	resp := &hostsyncv1.HostSyncServiceGetPolicyResponse{Head: c.head}
	if req.IfNot == nil || *req.IfNot != policyHash(doc) {
		resp.Policy = &commonv1.Entry{Object: doc, Sigs: [][]byte{fmt.Appendf(nil, "sig %d", req.GetVersion())}}
	}
	return resp, nil
}

func (f *fixture) held(h spool.PolicyHeld) {
	f.t.Helper()
	if err := f.apply.WritePolicyHeld(h); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) drained() []wire.Envelope {
	f.t.Helper()
	first, err := f.apply.Drain(build)
	if err != nil {
		f.t.Fatal(err)
	}
	second, err := f.apply.DrainPolicy(build)
	if err != nil {
		f.t.Fatal(err)
	}
	return append(first.Items, second.Items...)
}

func (f *fixture) delivered() []string {
	f.t.Helper()
	var lines []string
	for _, e := range f.drained() {
		switch {
		case e.Kind == wire.KindPolicy && bytes.Equal(e.Object, policyDoc(e.Version)):
			lines = append(lines, fmt.Sprintf("policy %d", e.Version))
		case e.Kind == wire.KindPolicy:
			lines = append(lines, fmt.Sprintf("policy %d with other bytes", e.Version))
		case e.Kind == wire.KindMarker && e.Gone:
			lines = append(lines, "marker gone")
		case e.Kind == wire.KindMarker:
			lines = append(lines, fmt.Sprintf("marker %d", e.Head))
		default:
			lines = append(lines, string(e.Kind))
		}
	}
	slices.Sort(lines)
	return lines
}

func describeAsks(reqs []*hostsyncv1.HostSyncServiceGetPolicyRequest) []string {
	var out []string
	for _, r := range reqs {
		if r.IfNot != nil {
			out = append(out, fmt.Sprintf("%d if_not %s", r.GetVersion(), *r.IfNot))
		} else {
			out = append(out, fmt.Sprint(r.GetVersion()))
		}
	}
	return out
}

func TestARoundWithNoPolicyJSONAsksNoGetPolicy(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{head: 8, versions: []uint64{7, 8}}.answer
	f.point(k)
	f.report("")
	s, w := f.start()
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	if n := len(k.policyRequests()); n != 0 {
		t.Errorf("GetPolicy was called %d times; want 0", n)
	}
}

func TestTheRoundAsksGetPolicyForWhatApplyHolds(t *testing.T) {
	h7 := policyHash(policyDoc(7))
	other := "sha256:" + strings.Repeat("a", 64)
	noDocument := func(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
		return &hostsyncv1.HostSyncServiceGetPolicyResponse{Head: 8}, nil
	}
	for _, c := range []struct {
		name   string
		held   spool.PolicyHeld
		answer func(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error)
		asks   []string
		want   []string
	}{
		{"current, marker echoed", spool.PolicyHeld{Version: 7, Hash: h7, Head: 7}, policyChain{7, []uint64{7}}.answer,
			[]string{"7 if_not " + h7}, nil},
		{"current, marker not echoed", spool.PolicyHeld{Version: 7, Hash: h7, Head: 6}, policyChain{7, []uint64{7}}.answer,
			[]string{"7 if_not " + h7}, []string{"marker 7"}},
		{"behind", spool.PolicyHeld{Version: 7, Hash: h7, Head: 7}, policyChain{8, []uint64{7, 8}}.answer,
			[]string{"7 if_not " + h7, "8"}, []string{"marker 8", "policy 8"}},
		{"forked", spool.PolicyHeld{Version: 7, Hash: other}, policyChain{7, []uint64{7}}.answer,
			[]string{"7 if_not " + other}, []string{"marker 7", "policy 7"}},
		{"forked, the held file", spool.PolicyHeld{Version: 7, Hash: other, Head: 7, Forked: true}, policyChain{7, []uint64{7}}.answer,
			[]string{"7"}, []string{"policy 7"}},
		{"forked, the marker echoes", spool.PolicyHeld{Version: 7, Hash: h7, Head: 7, Forked: true}, policyChain{7, []uint64{7}}.answer,
			[]string{"7"}, []string{"policy 7"}},
		{"anchor only", spool.PolicyHeld{Version: 7}, policyChain{8, []uint64{7, 8}}.answer,
			[]string{"7", "8"}, []string{"marker 8", "policy 7", "policy 8"}},
		{"anchor only, no document", spool.PolicyHeld{Version: 7}, noDocument, []string{"7"}, nil},
		{"not found", spool.PolicyHeld{Version: 7, Hash: h7, Head: 7}, policyChain{}.answer,
			[]string{"7 if_not " + h7}, []string{"marker gone"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.getPolicy = c.answer
			f.point(k)
			f.report("")
			f.held(c.held)
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			if got := describeAsks(k.policyRequests()); !slices.Equal(got, c.asks) {
				t.Errorf("asked %q; want %q", got, c.asks)
			}
			if got := f.delivered(); !slices.Equal(got, c.want) {
				t.Errorf("%s: delivered %q; want %q", c.name, got, c.want)
			}
		})
	}
}

func TestPolicyFilesStageOutsideTheGrantsBudget(t *testing.T) {
	record := func(i int) *commonv1.Entry { return &commonv1.Entry{Object: fmt.Appendf(nil, "record %d", i)} }
	for _, c := range []struct {
		name   string
		answer func(n int, req *hostsyncv1.FetchRequest) *hostsyncv1.FetchResponse
		grants int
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
		}, wire.MaxFiles},
		{"8.5 MiB", func(n int, _ *hostsyncv1.FetchRequest) *hostsyncv1.FetchResponse {
			doc := &commonv1.Entry{Object: bytes.Repeat([]byte{byte('0' + n%10)}, 3<<20)}
			return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: doc}}
		}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			calls := 0
			k.fetch = func(_ context.Context, req *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				calls++
				return c.answer(calls, req), nil
			}
			k.getPolicy = policyChain{8, []uint64{7, 8}}.answer
			f.point(k)
			f.report("")
			f.held(spool.PolicyHeld{Version: 7})
			s, w := f.start()
			if e, err := s.round(t.Context(), w); e != endCap || err != nil {
				t.Fatalf("the round ended on %q, %v; want the cap", e, err)
			}
			got := f.delivered()
			rest := slices.DeleteFunc(slices.Clone(got), func(l string) bool { return l == "grants" || l == "revocation" })
			if want := []string{"marker 8", "policy 7", "policy 8"}; len(got)-len(rest) != c.grants || !slices.Equal(rest, want) {
				t.Errorf("staged %d grants and %q; want %d and %q", len(got)-len(rest), rest, c.grants, want)
			}
		})
	}
}

func TestAGetPolicyFailureStagesNoPolicyAndKeepsTheGrants(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error)
		call   time.Duration
		calls  int
		said   string
		times  int
	}{
		{"unimplemented", nil, 0, 2, "serves no host delegation", 1},
		{"internal", func(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
			return nil, failWith(connect.CodeInternal)
		}, 0, 1, "", 0},
		{"a call timeout", func(ctx context.Context, _ *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, 300 * time.Millisecond, 1, "", 0},
		{"a document over the cap", func(context.Context, *hostsyncv1.HostSyncServiceGetPolicyRequest) (*hostsyncv1.HostSyncServiceGetPolicyResponse, error) {
			doc := &commonv1.Entry{Object: make([]byte, commonv1.MaxGrantsObject+1)}
			return &hostsyncv1.HostSyncServiceGetPolicyResponse{Head: 7, Policy: doc}, nil
		}, 0, 1, "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			fetches := 0
			k.fetch = func(context.Context, *hostsyncv1.FetchRequest) (*hostsyncv1.FetchResponse, error) {
				if fetches++; fetches == 1 {
					return &hostsyncv1.FetchResponse{Answer: &hostsyncv1.FetchResponse_Grants{Grants: &commonv1.Entry{Object: []byte("a grants document")}}}, nil
				}
				return &hostsyncv1.FetchResponse{}, nil
			}
			k.getPolicy = c.answer
			f.point(k)
			f.report("")
			f.held(spool.PolicyHeld{Version: 7, Hash: policyHash(policyDoc(7))})
			s, w := f.start()
			var logs bytes.Buffer
			s.Log = slog.New(slog.NewTextHandler(&logs, nil))
			s.t.backoff, s.t.maxBackoff = time.Minute, time.Minute
			if c.call > 0 {
				s.t.call = c.call
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatalf("round failed: %v", err)
			}
			if got := f.delivered(); !slices.Equal(got, []string{"grants"}) {
				t.Errorf("delivered %q; want the grants document alone", got)
			}
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatalf("round failed: %v", err)
			}
			if n := len(k.policyRequests()); n != c.calls {
				t.Errorf("GetPolicy was called %d times in 2 rounds; want %d", n, c.calls)
			}
			if c.said != "" {
				if n := strings.Count(logs.String(), c.said); n != c.times {
					t.Errorf("%d log lines held %q in 2 rounds; want %d", n, c.said, c.times)
				}
			}
		})
	}
}

func TestAPolicyJSONThatDoesNotDecodeAsksNoGetPolicy(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{7, []uint64{7}}.answer
	f.point(k)
	f.report("")
	if err := os.WriteFile(f.path("outbox", spool.PolicyName), []byte(`{"v":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, w := f.start()
	var logs bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&logs, nil))
	for range 2 {
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatalf("round failed: %v", err)
		}
	}
	if n := len(k.policyRequests()); n != 0 {
		t.Errorf("GetPolicy was called %d times; want 0", n)
	}
	if n := strings.Count(logs.String(), "sync asks for no policy"); n != 2 {
		t.Errorf("%d log lines said that sync asks for no policy in 2 rounds; want 2", n)
	}
}

func TestTheHeldFileOfAForkedHostIsDeliveredAgainAfterTheFork(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{7, []uint64{7}}.answer
	f.point(k)
	f.report("")
	h := spool.PolicyHeld{Version: 7, Hash: "sha256:" + strings.Repeat("a", 64), Head: 7}
	s, w := f.start()
	var all []string
	for _, forked := range []bool{false, true} {
		h.Forked = forked
		f.held(h)
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		all = append(all, f.delivered()...)
	}
	if want := []string{"policy 7", "policy 7"}; !slices.Equal(all, want) {
		t.Errorf("delivered %q in a round before the fork and a round after; want %q", all, want)
	}
}

func TestTheMarkerNamesTheRecordItAnswers(t *testing.T) {
	h7 := policyHash(policyDoc(7))
	for _, c := range []struct {
		name string
		held spool.PolicyHeld
	}{
		{"a record with a hash", spool.PolicyHeld{Version: 7, Hash: h7, Head: 6}},
		{"the anchor only", spool.PolicyHeld{Version: 7}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			k := newCoordinator(t)
			k.getPolicy = policyChain{7, []uint64{7}}.answer
			f.point(k)
			f.report("")
			f.held(c.held)
			s, w := f.start()
			if _, err := s.round(t.Context(), w); err != nil {
				t.Fatal(err)
			}
			var markers []wire.Envelope
			for _, e := range f.drained() {
				if e.Kind == wire.KindMarker {
					markers = append(markers, e)
				}
			}
			if len(markers) != 1 || markers[0].Version != c.held.Version || markers[0].Hash != c.held.Hash {
				t.Errorf("staged markers %+v; want 1 for version %d and hash %q", markers, c.held.Version, c.held.Hash)
			}
		})
	}
}

func TestTheSameMarkerIsDeliveredOnceForOnePolicyJSON(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{7, []uint64{7}}.answer
	f.point(k)
	f.report("")
	h := spool.PolicyHeld{Version: 7, Hash: policyHash(policyDoc(7)), Head: 6}
	f.held(h)
	s, w := f.start()
	var all []string
	for range 2 {
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		all = append(all, f.delivered()...)
	}
	h.Head = 7
	f.held(h)
	if _, err := s.round(t.Context(), w); err != nil {
		t.Fatal(err)
	}
	all = append(all, f.delivered()...)
	if !slices.Equal(all, []string{"marker 7"}) {
		t.Errorf("delivered %q in 3 rounds; want 1 marker 7", all)
	}
}

func TestABatchTakesNoMorePolicyFilesThanTheSecondPassReads(t *testing.T) {
	f := newFixture(t)
	s, _ := f.start()
	b := newBatch(s.side)
	policy := func(v uint64) wire.Envelope {
		return wire.Envelope{Build: build, Kind: wire.KindPolicy, Object: policyDoc(v), Version: v}
	}
	marker := wire.Envelope{Build: build, Kind: wire.KindMarker, Head: 7}
	for _, c := range []struct {
		e  wire.Envelope
		ok bool
	}{{policy(7), true}, {policy(8), true}, {policy(9), false}, {marker, true}, {marker, false}} {
		if ok, err := b.addPolicy(c.e, ""); ok != c.ok || err != nil {
			t.Errorf("addPolicy of a %s file gave %v, %v; want %v after %d files", c.e.Kind, ok, err, c.ok, len(b.staged))
		}
	}
}

func TestAPolicyFileThatApplyDidNotTakeIsDeliveredOncePerReport(t *testing.T) {
	f := newFixture(t)
	k := newCoordinator(t)
	k.getPolicy = policyChain{7, []uint64{7}}.answer
	f.point(k)
	f.report("")
	f.held(spool.PolicyHeld{Version: 7})
	s, w := f.start()
	var all []string
	for range 2 {
		if _, err := s.round(t.Context(), w); err != nil {
			t.Fatal(err)
		}
		all = append(all, f.delivered()...)
	}
	if want := []string{"marker 7", "policy 7"}; !slices.Equal(all, want) {
		t.Errorf("delivered %q in 2 rounds; want %q", all, want)
	}
}
