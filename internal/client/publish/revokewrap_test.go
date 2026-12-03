package publish

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestAnAgentRevocationThatIsNotPublishedLeavesPolicyYAMLAsTheNextPublishNeedsIt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		setup       func(t *testing.T, w *revokeWorld)
		answer      string
		wantErr     string
		fileKept    bool
		headHolds   bool
		wantPending bool
	}{
		{"the owner confirms the publish", func(*testing.T, *revokeWorld) {}, "y\n", "", false, false, false},
		{"the owner refuses the publish", func(t *testing.T, w *revokeWorld) { w.helper.withoutBatches(t) }, "n\n", "restored", true, true, false},
		{"the upload fails after the pair is signed", func(_ *testing.T, w *revokeWorld) { w.co.downPublish.Store(true) }, "y\n",
			"tilism publish, which sends the saved pair, or says how to drop it with tilism change cancel", false, true, true},
		{"the head moves after an earlier publish kept its pair", func(t *testing.T, w *revokeWorld) {
			w.writePolicy(t, strings.Replace(w.original, "  deploy: {account: deploy}\n", "  deploy: {account: deploy}\n  ops: {account: ops}\n", 1))
			w.co.downPublish.Store(true)
			w.admin.In = strings.NewReader("y\n")
			if err := w.publish(t); err == nil {
				t.Fatal("the publish against a coordinator that refuses to take a policy succeeded")
			}
			w.co.downPublish.Store(false)
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
			w.writePolicy(t, w.original)
		}, "y\n", "or says how to drop it with tilism change cancel when it can't be sent", false, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			tc.setup(t, w)
			w.admin.In = strings.NewReader(tc.answer)
			err := w.publisher().RevokeAgent(t.Context(), botName)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("RevokeAgent = %v, want %q", err, tc.wantErr)
			}
			file, readErr := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
			if readErr != nil || (string(file) == w.original) != tc.fileKept {
				t.Errorf("policy.yaml is %q (%v), want the original = %v", file, readErr, tc.fileKept)
			}
			if _, held := w.headDoc(t).Agents.Get(botName); held != tc.headHolds || len(w.co.posted) != 1 {
				t.Errorf("the head holds the agent = %v and %d records are posted, want %v and 1", held, len(w.co.posted), tc.headHolds)
			}
			if waits, statErr := localstate.PendingPublishExists(w.paths.Owner); statErr != nil || waits != tc.wantPending {
				t.Errorf("a signed pair waits = %v (%v), want %v", waits, statErr, tc.wantPending)
			}
			if told := errors.Is(err, ErrPairWaits); told != tc.wantPending {
				t.Errorf("the error wraps ErrPairWaits = %v, want %v, the same as whether a pair waits", told, tc.wantPending)
			}
		})
	}
}

// TestAnAgentRevocationTakesTheAgentOutOfTheScopesThatNameItAndDropsTheDelegationThatItEmpties holds that a scope that only
// the agent filled leaves with its keys, because a scope with no agent lets in every agent.
func TestAnAgentRevocationTakesTheAgentOutOfTheScopesThatNameItAndDropsTheDelegationThatItEmpties(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		scopeAgents     string
		wantDelegations []string
		wantScope       []string
		wantLine        string
	}{
		{"a scope that names another agent too", botName + ", builder", []string{"ci"}, []string{"ci/builder"}, `It also takes the agent out of the scope.agents of the delegation "ci"`},
		{"a scope that only the agent filled", botName, nil, nil, `It also drops the delegation "ci" and its keys`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			botEntry := "  " + botName + ": {key: " + w.botLine + "}\n"
			file := strings.Replace(w.original, botEntry, botEntry+"  builder: {key: "+keyLineOf(t)+"}\n", 1)
			w.writePolicy(t, strings.Replace(file, "accounts: [deploy]}", "accounts: [deploy], agents: ["+tc.scopeAgents+"]}", 1))
			w.answer("y")
			if err := w.publisher().RevokeAgent(t.Context(), botName); err != nil {
				t.Fatalf("RevokeAgent: %v", err)
			}
			head := w.headDoc(t)
			if _, held := head.Agents.Get(botName); held || !slices.Equal(delegationNamesOf(head), tc.wantDelegations) || !slices.Equal(scopeEntriesOf(head), tc.wantScope) {
				t.Errorf("the head holds the agent = %v, the delegations %v and the scope entries %v, want no agent, %v and %v", held, delegationNamesOf(head), scopeEntriesOf(head), tc.wantDelegations, tc.wantScope)
			}
			if want := "policy.yaml takes its grants with it.\n" + tc.wantLine; !strings.Contains(w.out.String(), want) {
				t.Errorf("the owner was told:\n%s\nwant the edit's lead and then a line that says %q", w.out, tc.wantLine)
			}
		})
	}
}

func TestAnAnswerToThePostThatIsNoStoredVerdictLeavesTheRevocationUnconfirmed(t *testing.T) {
	t.Parallel()
	refused := ownerv1.Refusal_REFUSAL_QUORUM
	stored := &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
	tests := []struct {
		name    string
		answer  func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error)
		wantErr string
		held    bool
	}{
		{"a refusal", func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
			return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &refused}}}, nil
		}, "refused the record (REFUSAL_QUORUM)", false},
		{"2 results to 1 record", func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
			return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{stored, stored}}, nil
		}, "answered 2 results to 1 record", true},
		{"a send that failed", func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
			return nil, errors.New("the store is down")
		}, "the call to the coordination service failed", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			w.co.answerRecords.Store(&tc.answer)
			err := w.publisher().RevokeAgent(t.Context(), botName)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errors.Is(err, ErrRecordHeld) != tc.held {
				t.Fatalf("RevokeAgent = %v, want an error saying %q that matches ErrRecordHeld = %v", err, tc.wantErr, tc.held)
			}
			file, readErr := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
			if readErr != nil || (string(file) == w.original) == tc.held || strings.Contains(w.out.String(), "Posted") {
				t.Errorf("policy.yaml is %q (%v) and the owner was told:\n%s\nwant it unchanged only for a refusal, and no word of a posted revocation", file, readErr, w.out)
			}
			un, _, unErr := held.Unposted(w.paths.Owner, tenant)
			if unErr != nil || (len(un) == 1) != tc.held {
				t.Errorf("%d records are unposted (%v), want 1 only when the service gave no verdict", len(un), unErr)
			}
		})
	}
}

func TestAnAgentRevocationBesideAChangeThatWaitsIsNotReportedAsPublished(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, w *revokeWorld)
		told  string
	}{
		{"the removal's own publish keeps a change", func(*testing.T, *revokeWorld) {}, "The removal is in the change that waits"},
		{"an earlier change waits", func(t *testing.T, w *revokeWorld) {
			w.writePolicy(t, w.original+"break_glass: ["+emergencyKey(t)+"]\n")
			w.admin.In = strings.NewReader("y\n")
			if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
				t.Fatalf("the change that needs 2 keys: publish = %v, want %v", err, ErrChangeWaits)
			}
			w.admin.In = strings.NewReader("y\n")
			w.writePolicy(t, w.original)
		}, "The removal goes in the next publish after the change completes or is cancelled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
			w.admin.In = strings.NewReader("y\n")
			tc.setup(t, w)
			requests, already := len(w.co.requests), w.out.Len()
			err := w.publisher().RevokeAgent(t.Context(), botName)
			kept := w.keptChange(t)
			if !errors.Is(err, ErrChangeWaits) || errors.Is(err, ErrPairWaits) || !strings.Contains(err.Error(), kept.ID()) || !strings.Contains(err.Error(), "left without it") {
				t.Fatalf("RevokeAgent = %v, want %v and no %v, naming %s and saying the file is left without the agent", err, ErrChangeWaits, ErrPairWaits, kept.ID())
			}
			if !strings.Contains(err.Error(), tc.told) {
				t.Errorf("RevokeAgent = %v, want it to say %q, which is the one that is true of this change", err, tc.told)
			}
			file, readErr := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
			if _, held := w.headDoc(t).Agents.Get(botName); readErr != nil || strings.Contains(string(file), botName) || !held {
				t.Errorf("policy.yaml is %q (%v) and the head holds the agent = %v, want a file without the agent and a head that still holds it", file, readErr, held)
			}
			if told := w.out.String()[already:]; len(w.co.posted) != 1 || len(w.co.requests) != requests || strings.Contains(told, "Published your policy.") {
				t.Errorf("%d records were posted and %d policies sent after %d, and the owner was told %q, want 1 record, no policy and no word of a publish", len(w.co.posted), len(w.co.requests), requests, told)
			}
		})
	}
}

func TestAnAgentThatPolicyYAMLAlreadyLacksIsRevokedAndNothingIsPublished(t *testing.T) {
	t.Parallel()
	w := newRevokeWorld(t)
	without := "hosts: {" + botServer + ": {}}\n"
	w.writePolicy(t, without)
	requests := len(w.co.requests)
	if err := w.publisher().RevokeAgent(t.Context(), botName); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	if file, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName)); err != nil || string(file) != without {
		t.Errorf("policy.yaml is %q (%v), want it as the owner had it", file, err)
	}
	if len(w.co.posted) != 1 || len(w.co.requests) != requests || !strings.Contains(w.out.String(), "needs no change") {
		t.Errorf("%d records were posted and %d policies sent after %d, and the owner was told:\n%s\nwant 1 record, no policy, and a word that the file needs no change", len(w.co.posted), len(w.co.requests), requests, w.out)
	}
}
