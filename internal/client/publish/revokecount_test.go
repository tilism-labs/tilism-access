package publish

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	stallDeadline = 200 * time.Millisecond
	stallLimit    = 3 * time.Second
)

func (rw *revokeWorld) agentRecords(t *testing.T, n int, signer ssh.Signer, key string) {
	t.Helper()
	for ts := uint64(1); n > 0; ts++ {
		count := min(n, entriesPerRecord)
		add := make([]bundle.Target, count)
		for i := range add {
			add[i] = bundle.Target{Key: key}
		}
		_, msg, err := bundle.NewRevocationDraft(bundle.KindRevokeAgent, bundle.Revocation{Tenant: rw.headDoc(t).Tenant, Role: "agent", Scope: "tenant", TS: ts, Add: bundle.NewList(add...)})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(signer, bundle.NamespaceRevokeAgent, msg)
		if err != nil {
			t.Fatal(err)
		}
		rw.co.listed = append(rw.co.listed, &commonv1.Entry{Object: msg, Sigs: [][]byte{sig}})
		n -= count
	}
}

func (rw *revokeWorld) junkRecords(t *testing.T, n int, namespace string, object func(i int) []byte) {
	t.Helper()
	stranger, _ := ed25519Signer(t)
	sig, err := sshsig.Sign(stranger, namespace, []byte("junk"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		rw.co.listed = append(rw.co.listed, &commonv1.Entry{Object: object(i), Sigs: [][]byte{sig}})
	}
}

func (rw *revokeWorld) runningClock() (advance func(time.Duration)) {
	var offset atomic.Int64
	rw.admin.Now = func() time.Time { return rw.now.Add(time.Duration(offset.Load())) }
	rw.co.now = rw.admin.Now
	return func(d time.Duration) { offset.Add(int64(d)) }
}

type agentVerifications struct {
	sigdoc.Verifier
	n    atomic.Int32
	each func()
}

func (v *agentVerifications) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	if namespace == bundle.NamespaceRevokeAgent {
		v.n.Add(1)
		if v.each != nil {
			v.each()
		}
	}
	return v.Verifier.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

func TestARevocationThatTheAgentRoleCannotTakeGoesAsAnOwnerRecord(t *testing.T) {
	t.Parallel()
	var (
		agentNS     = bundle.NamespaceRevokeAgent
		otherNS     = bundle.NamespaceRevokeNarrowing
		stranger, _ = ed25519Signer(t)
		numbered    = func(i int) []byte { return []byte(strconv.Itoa(i)) }
		large       = func(i int) []byte { b := make([]byte, 64<<10); copy(b, numbered(i)); return b }
	)
	tests := []struct {
		name  string
		setup func(t *testing.T, w *revokeWorld)
		says  string
		posts int
	}{
		{"no records listed", func(*testing.T, *revokeWorld) {}, "", 1},
		{"a device clock an hour behind the real one", func(_ *testing.T, w *revokeWorld) { w.now = w.now.Add(-time.Hour) }, "", 1},
		{"100 entries listed", func(t *testing.T, w *revokeWorld) { w.agentRecords(t, 100, w.read, w.botLine) }, "", 1},
		{"the cap's entries listed", func(t *testing.T, w *revokeWorld) { w.agentRecords(t, agentCap, w.read, w.botLine) }, "is at its cap", 1},
		{"the cap's entries that no read key of the head signed", func(t *testing.T, w *revokeWorld) { w.agentRecords(t, agentCap, stranger, w.botLine) }, "", 1},
		{"the cap's entries that the read key signed for a key that no agent holds", func(t *testing.T, w *revokeWorld) {
			w.agentRecords(t, agentCap, w.read, keyLineOf(t))
		}, "", 1},
		{"more agent records than the service may store", func(t *testing.T, w *revokeWorld) {
			w.co.page = 500
			w.junkRecords(t, agentRoom+1, agentNS, numbered)
		}, "is at its cap", 1},
		{"more records of other roles than the agent room holds", func(t *testing.T, w *revokeWorld) {
			w.co.page = 500
			w.junkRecords(t, agentRoom+1, otherNS, numbered)
		}, "", 1},
		{"a service that refuses the agent record for its cap", func(_ *testing.T, w *revokeWorld) {
			answer := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				result := &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
				if ns, err := sshsig.Namespace(entries[0].GetSigs()[0]); err == nil && ns == agentNS {
					full := ownerv1.Refusal_REFUSAL_CAP
					result = &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &full}
				}
				return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{result}}, nil
			}
			w.co.answerRecords.Store(&answer)
		}, "refused the agent record for its cap", 2},
		{"a list that can't be read", func(_ *testing.T, w *revokeWorld) { w.co.listFails.Store(true) }, "could not be counted", 1},
		{"a list that stalls", func(_ *testing.T, w *revokeWorld) {
			w.countLife = stallDeadline
			w.co.stalls.Store(true)
		}, "could not be counted", 1},
		{"a list whose 3 pages outlast the count", func(t *testing.T, w *revokeWorld) {
			advance := w.runningClock()
			pass := func() { advance(10 * time.Second) }
			w.co.onList.Store(&pass)
			w.junkRecords(t, 12, otherNS, numbered)
		}, "took longer than", 1},
		{"a list with an empty page that has a next", func(_ *testing.T, w *revokeWorld) { w.co.endless.Store(true) }, "an empty page that has a next", 1},
		{"agent records of more than the agent room's bytes", func(t *testing.T, w *revokeWorld) {
			w.countLife = 10 * time.Minute
			w.co.page = 5
			w.junkRecords(t, maxListedBytes/(64<<10)+1, agentNS, large)
		}, fmt.Sprintf("longer than %d KiB", maxListedBytes>>10), 1},
		{"records of other roles of more than the agent room's bytes, as a full narrowing room holds", func(t *testing.T, w *revokeWorld) {
			w.countLife = 10 * time.Minute
			w.co.page = 5
			w.junkRecords(t, maxListedBytes/(64<<10)+1, otherNS, large)
		}, "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			w.co.page = 4
			tc.setup(t, w)
			if err := w.publisher().RevokeAgent(t.Context(), botName); err != nil {
				t.Fatalf("RevokeAgent: %v", err)
			}
			owner := tc.says != ""
			want, kind := bundle.NamespaceRevokeAgent, bundle.KindRevokeAgent
			if owner {
				want, kind = bundle.NamespaceRevokeOwner, bundle.KindRevokeOwner
			}
			last := len(w.co.posted) - 1
			if len(w.co.posted) != tc.posts || w.postedNamespace(t, last) != want {
				t.Fatalf("the coordinator took %d records, the last in %q, want %d and one in %q", len(w.co.posted), w.postedNamespace(t, last), tc.posts, want)
			}
			if told := strings.Contains(w.out.String(), "The same entries go as an owner record"); told != owner || (owner && !strings.Contains(w.out.String(), tc.says)) {
				t.Errorf("the owner was told of the owner record = %v, want %v, with %q in:\n%s", told, owner, tc.says, w.out)
			}
			if asked := w.asked(t); (len(asked) == len(firstAsked)+2) != owner {
				t.Errorf("the helper was asked %v, want 1 touch more than the publish's own exactly when the record is the owner's", asked)
			}
			if got := targets(w.postedRevocation(t, last, kind)); len(got) != 3 || !slices.Contains(got, bundle.Target{Key: w.botLine}) {
				t.Errorf("the record holds %+v, want the agent's key and its name under 2 CAs", got)
			}
		})
	}
}

func TestACountThatVerifiesPastItsDeadlineStopsAndSendsTheOwnerRecord(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		records  int
		cost     func(verification int32) time.Duration
		verified int32
	}{
		{"records left to check", 2*entriesPerRecord + 1, func(int32) time.Duration { return 8 * time.Second }, 3},
		{"the last check ends past the deadline", 1, func(n int32) time.Duration {
			if n == 2 {
				return 25 * time.Second
			}
			return 0
		}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			w.agentRecords(t, tc.records, w.read, w.botLine)
			advance := w.runningClock()
			counted := &agentVerifications{Verifier: w.verifier}
			counted.each = func() { advance(tc.cost(counted.n.Load())) }
			var atPost atomic.Int32
			answer := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				atPost.Store(counted.n.Load())
				return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}}}, nil
			}
			w.co.answerRecords.Store(&answer)
			p := w.publisher()
			p.Verifier = counted
			if err := p.RevokeAgent(t.Context(), botName); err != nil {
				t.Fatalf("RevokeAgent: %v", err)
			}
			if got := atPost.Load(); got != tc.verified {
				t.Errorf("%d signatures in the agent namespace were checked, want %d: the device's own and the listed records before the deadline", got, tc.verified)
			}
			if len(w.co.posted) != 1 || w.postedNamespace(t, 0) != bundle.NamespaceRevokeOwner || !strings.Contains(w.out.String(), "took longer than") {
				t.Errorf("the coordinator took %d records, the first in %q, want 1 owner record after a count that was too slow:\n%s", len(w.co.posted), w.postedNamespace(t, 0), w.out)
			}
		})
	}
}
