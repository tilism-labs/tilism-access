package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

type agentWorld struct{ *world }

func newAgentWorld(t *testing.T) *agentWorld { return agentWorldOn(t, publishedWorld(t)) }

func agentWorldOn(t *testing.T, w *world) *agentWorld {
	t.Helper()
	narrowing, sync := keyLineOf(t), keyLineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	w.saveStore(t, enrolledHosts(t, "web1", "web2"))
	if _, err := w.publishFile(t, serversChanged); err != nil {
		t.Fatalf("the publish of the head: %v", err)
	}
	w.phonePublishes(t, func(d *policydoc.Doc) { d.RoutineCA = keyLineOf(t) })
	return &agentWorld{w}
}

func (w *agentWorld) add(t *testing.T, name, keyLine, answer string) error {
	t.Helper()
	w.admin.In = strings.NewReader(answer)
	return w.publisher().publishAgent(t.Context(), w.paths, name, keyLine)
}

func (w *agentWorld) file(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, policy.FileName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAnAgentPublishThatDoesNotHappenRestoresPolicyYAML(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		key     func(t *testing.T, w *agentWorld) string
		noBatch bool
		answer  string
		want    string
	}{
		{"the owner declines the publish", func(t *testing.T, _ *agentWorld) string { return keyLineOf(t) }, true, "n\n", "restored"},
		{"the key is also an admin key", func(t *testing.T, w *agentWorld) string { return adminLine(w.headDoc(t), "phone") }, false, "y\n", "restored"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAgentWorld(t)
			if tc.noBatch {
				w.helper.withoutBatches(t)
			}
			key := tc.key(t, w)
			before, version, asked, requests := w.file(t), w.headDoc(t).Version, len(w.asked(t)), len(w.co.requests)
			err := w.add(t, "bot", key, tc.answer)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("publishAgent = %v, want an error that says %q", err, tc.want)
			}
			if after := w.file(t); !bytes.Equal(after, before) || w.headDoc(t).Version != version || len(w.signedSince(t, asked)) != 0 || len(w.co.requests) != requests {
				t.Errorf("policy.yaml is %q, the head is version %d, the helper signed %v and the coordinator took %d more requests, want the file as it was (%q), version %d and none of the rest", after, w.headDoc(t).Version, w.signedSince(t, asked), len(w.co.requests)-requests, before, version)
			}
			if waits, statErr := localstate.PendingPublishExists(w.paths.Owner); statErr != nil || waits {
				t.Errorf("a signed pair waits = %v (%v), want none", waits, statErr)
			}
		})
	}
}

func TestAnAgentPublishCarriesTheGrantsWrittenForIt(t *testing.T) {
	t.Parallel()
	w := newAgentWorld(t)
	w.writePolicy(t, serversChanged+"grants:\n  - {who: bot, as: deploy, on: web1}\n")
	key, version, out := keyLineOf(t), w.headDoc(t).Version, w.out.Len()
	if err := w.add(t, "bot", key, "y\n"); err != nil {
		t.Fatalf("publishAgent: %v\n%s", err, w.out)
	}
	head := w.headDoc(t)
	agent, held := head.Agents.Get("bot")
	if !held || agent.Key != key || head.Version != version+1 || head.Grants.Len() != 1 {
		t.Errorf("the head is version %d, holds the agent = %v with the key %q and %d grants, want version %d, the agent with %q and 1 grant", head.Version, held, agent.Key, head.Grants.Len(), version+1, key)
	}
	told := w.out.String()[out:]
	for _, want := range []string{`the agent "bot" with the key SHA256:`, `the grant to "bot" as "deploy" on "web1"`, `web1: the routine login "deploy@web1"`} {
		if !strings.Contains(told, want) {
			t.Errorf("the diff that the owner confirmed does not say %q:\n%s", want, told)
		}
	}
}

func newAgentAddWorld(t *testing.T) (*inviteWorld, *agentWorld) {
	t.Helper()
	aw := agentWorldOn(t, sealedWorld(t))
	return inviteWorldOn(t, aw.world), aw
}

func (w *inviteWorld) joinsAtTheFirstWait(t *testing.T, out *bytes.Buffer, code func(shown string) string, answer string) {
	t.Helper()
	w.inv.getAnswer = func(s *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		s.State = ownerv1.InviteState_INVITE_STATE_APPROVED
		return s, nil
	}
	w.inv.waitAnswer = func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		if n != 1 {
			return stored, nil
		}
		tok, err := join.DecodeToken(strings.TrimSpace(out.String()))
		if err != nil {
			return nil, err
		}
		entry, shown, err := w.joinFor(tok)
		if err != nil {
			return nil, err
		}
		held := w.inv.stored[tok.InviteID()]
		held.Join, held.State = entry, ownerv1.InviteState_INVITE_STATE_JOINED
		stored.Join, stored.State = entry, ownerv1.InviteState_INVITE_STATE_JOINED
		w.in.type_(code(shown) + "\n" + answer)
		return stored, nil
	}
}

func TestAddAgentPublishesAKeyOnlyAfterItsCodeMatchedAndAnswersEachRefusalWithTheInvitesFate(t *testing.T) {
	t.Parallel()
	right := strings.ToLower
	inviteOnly, invitePlusPublish := []string{"sign"}, []string{"sign", "sign-host-certs"}
	tests := []struct {
		name      string
		prepare   func(t *testing.T, aw *agentWorld)
		noBatch   bool
		code      func(shown string) string
		answer    string
		wantErr   error
		wantText  string
		published bool
		kept      bool
		approvals []string
		cancelled ownerv1.CancelReason
		told      []string
	}{
		{name: "the code matched and the owner confirmed", code: right, answer: "y\n", published: true, kept: true, approvals: invitePlusPublish,
			told: []string{"Ctrl-C stops the wait and leaves the invite open until ", "the next tilism agent add " + inviteAgent + " offers to cancel it"}},
		{name: "a wrong code", code: func(string) string { return "ZZZZZZZZ" }, answer: "y\n", wantErr: join.ErrMismatch, wantText: "Run tilism agent add " + inviteAgent + " for a new one",
			approvals: inviteOnly, cancelled: ownerv1.CancelReason_CANCEL_REASON_MISMATCH},
		{name: "the owner declines the publish", noBatch: true, code: right, answer: "n\n", wantText: "The invite for " + inviteAgent + " is cancelled when this command ends",
			approvals: inviteOnly, cancelled: ownerv1.CancelReason_CANCEL_REASON_OWNER},
		{name: "a publish that needs a second admin key", prepare: func(t *testing.T, aw *agentWorld) {
			aw.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
		}, code: right, answer: "y\n", wantErr: ErrChangeWaits, kept: true, approvals: invitePlusPublish},
		{name: "a publish that signs a pair that could not be sent", prepare: func(_ *testing.T, aw *agentWorld) { aw.co.downPublish.Store(true) },
			code: right, answer: "y\n", wantErr: ErrPairWaits, kept: true, approvals: invitePlusPublish},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, aw := newAgentAddWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, aw)
			}
			var token bytes.Buffer
			w.admin.Out = &token
			w.joinsAtTheFirstWait(t, &token, tc.code, tc.answer)
			approvals := t.TempDir()
			w.helper.set(t, signertest.StateEnv, approvals)
			if tc.noBatch {
				w.helper.withoutBatches(t)
			}
			before, version := aw.file(t), w.headDoc(t).Version
			err := w.publisher().AddAgent(t.Context(), w.name)
			if (tc.wantErr == nil && tc.wantText == "") != (err == nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (err != nil && !strings.Contains(err.Error(), tc.wantText)) {
				t.Fatalf("AddAgent = %v, want an error that is %v and says %q\n%s", err, tc.wantErr, tc.wantText, w.out)
			}
			agent, held := w.headDoc(t).Agents.Get(w.name)
			if held != tc.published || (held && agent.Key != keyLine(w.agent.PublicKey())) {
				t.Errorf("the head holds the agent = %v with the key %q, want held = %v and the key of its join", held, agent.Key, tc.published)
			}
			if !tc.published && w.headDoc(t).Version != version {
				t.Errorf("the head moved to version %d from %d, though no agent was published", w.headDoc(t).Version, version)
			}
			if named, _ := policy.AgentNamed(aw.file(t), w.name); named != tc.kept || (!tc.kept && !bytes.Equal(aw.file(t), before)) {
				t.Errorf("policy.yaml names the agent = %v, want %v, and the file is as it was unless the agent is kept", named, tc.kept)
			}
			if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, tc.approvals) {
				t.Errorf("the owner was asked to approve %v (%v), want %v", got, err, tc.approvals)
			}
			_, _, cancels := w.inv.snapshot()
			wantCancels := 0
			if tc.cancelled != ownerv1.CancelReason_CANCEL_REASON_UNSPECIFIED {
				wantCancels = 1
			}
			if len(cancels) != wantCancels || (wantCancels == 1 && cancels[0].reason != tc.cancelled) {
				t.Errorf("the service took cancels %v, want %d with the reason %v", cancels, wantCancels, tc.cancelled)
			}
			for _, want := range tc.told {
				if !strings.Contains(w.out.String(), want) {
					t.Errorf("the run did not say %q on Admin.Err", want)
				}
			}
			if errors.Is(tc.wantErr, join.ErrMismatch) && w.in.unread() == 0 {
				t.Error("the owner's answer to the publish was read after a wrong code")
			}
			tok, tokErr := join.DecodeToken(strings.TrimSpace(token.String()))
			if tokErr != nil || strings.Count(token.String(), "\n") != 1 || tok.InviteID() == "" {
				t.Errorf("Admin.Out holds %q, want the join token on 1 line and nothing else (%v)", token.String(), tokErr)
			}
		})
	}
}

func TestAddAgentThatMeetsABusyLockAfterTheInviteWasSentIsALook(t *testing.T) {
	t.Parallel()
	w, _ := newAgentAddWorld(t)
	var token bytes.Buffer
	w.admin.Out = &token
	w.joinsAtTheFirstWait(t, &token, strings.ToLower, "y\n")
	joins := w.inv.waitAnswer
	w.inv.waitAnswer = func(n int, stored *ownerv1.StoredInvite) (*ownerv1.StoredInvite, error) {
		if n == 1 {
			held, err := localstate.LockMode(w.paths)
			if err != nil {
				t.Errorf("the lock of this test could not be taken: %v", err)
			} else {
				t.Cleanup(func() { _ = held.Release() })
			}
		}
		return joins(n, stored)
	}
	err := w.publisher().AddAgent(t.Context(), w.name)
	var look *LookError
	if !errors.As(err, &look) || errors.Is(err, localstate.ErrBusy) || !strings.Contains(err.Error(), "tilism agent add "+inviteAgent) {
		t.Errorf("AddAgent = %v, want a look that names tilism agent add %s and wraps no busy lock", err, inviteAgent)
	}
}

func TestPublishAgentRefusesAKeyThatThisRunsInviteDidNotApprove(t *testing.T) {
	t.Parallel()
	w, aw := newAgentAddWorld(t)
	other, otherMatch := w.matched(t)
	defer func() { _ = other.Close() }()
	w.name = "build"
	run := w.started(t)
	defer func() { _ = run.Close() }()
	before, version, signed := aw.file(t), w.headDoc(t).Version, w.signatures(t)
	for name, m := range map[string]join.Matched{"the match of another run's invite": otherMatch, "the zero match": {}} {
		t.Run(name, func(t *testing.T) {
			if err := run.PublishAgent(t.Context(), m); !errors.Is(err, errNotThisMatch) {
				t.Errorf("PublishAgent = %v, want %v", err, errNotThisMatch)
			}
			if after := aw.file(t); !bytes.Equal(after, before) || w.headDoc(t).Version != version || w.signatures(t) != signed {
				t.Errorf("policy.yaml is %q, the head is version %d and the helper signed %d more times, want none of them changed", after, w.headDoc(t).Version, w.signatures(t)-signed)
			}
		})
	}
}
