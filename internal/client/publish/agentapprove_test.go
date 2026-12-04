package publish

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var approveCalls = []string{"GetInvite", "WaitInvite", "RevealInvite", "CancelInvite"}

func (w *inviteWorld) refusedBeforeTheInvite(t *testing.T, since int) {
	t.Helper()
	calls, _, _ := w.inv.snapshot()
	if later := calls[since:]; slices.ContainsFunc(later, func(c string) bool { return slices.Contains(approveCalls, c) }) {
		t.Errorf("the service took %v, want none of %v", later, approveCalls)
	}
	if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.InvitePinsDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the pin store is there (%v), want it never opened", err)
	}
}

func TestAgentApproveOpensNothingUnlessTheNameHasExactly1OpenInvite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		open int
		is   error
	}{
		{"2 open invites for the name", 2, ErrOpenInvites},
		{"no open invite for the name", 0, ErrNoOpenInvite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			for i := range tc.open {
				w.inv.hold(strings.Repeat(string(rune('a'+i)), 32), inviteAgent, ownerv1.InviteState_INVITE_STATE_JOINED, w.clock.Now())
			}
			w.inv.hold(strings.Repeat("e", 32), "db-agent", ownerv1.InviteState_INVITE_STATE_JOINED, w.clock.Now())
			if err := w.publisher().ApproveAgent(t.Context(), w.name); err == nil || !errors.Is(err, tc.is) || !strings.Contains(err.Error(), "tilism agent add "+inviteAgent) {
				t.Fatalf("ApproveAgent = %v, want %v that names tilism agent add %s", err, tc.is, inviteAgent)
			}
			w.refusedBeforeTheInvite(t, 0)
		})
	}
}

func TestAgentApproveRefusesANameThatTheHeadHoldsAlready(t *testing.T) {
	t.Parallel()
	w, aw := newAgentAddWorld(t)
	run := w.started(t)
	w.agentJoins(t, run)
	other := entries(t, policydoc.Entry[policydoc.Agent]{Name: inviteAgent, Value: policydoc.Agent{Key: keyLineOf(t)}})
	aw.phonePublishes(t, func(d *policydoc.Doc) { d.Agents = other })
	if named, err := policy.AgentNamed(aw.file(t), inviteAgent); err != nil || named {
		t.Fatalf("policy.yaml names the agent = %v (%v), want a file that lacks it, as this device's is", named, err)
	}
	w.in.type_("ABCDEFGH\n")
	before, _, _ := w.inv.snapshot()
	if err := w.publisher().ApproveAgent(t.Context(), w.name); !errors.Is(err, policy.ErrAgentExists) {
		t.Fatalf("ApproveAgent = %v, want %v", err, policy.ErrAgentExists)
	}
	if after, _, _ := w.inv.snapshot(); len(after) != len(before) {
		t.Errorf("the service took %v after the refusal, want no call", after[len(before):])
	}
	if _, err := os.Lstat(filepath.Join(w.paths.Owner, localstate.InvitePinsDir, run.id)); !errors.Is(err, fs.ErrNotExist) || strings.Contains(w.out.String(), codePrompt) {
		t.Errorf("the pin of the invite is there (%v) or the owner was asked for a code, want neither", err)
	}
}

func TestAgentApproveVerifiesTheInviteUnderItsOwnHead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		serve func(t *testing.T, w *inviteWorld)
		is    error
	}{
		{name: "an invite that a key outside this device's head signed", is: sshsig.ErrUntrustedKey, serve: func(t *testing.T, w *inviteWorld) {
			run := w.started(t)
			w.agentJoins(t, run)
			outsider, _ := ed25519Signer(t)
			w.inv.edit(t, run.id, func(s *ownerv1.StoredInvite) {
				sig, err := sshsig.Sign(outsider, agentdoc.NamespaceInvite, s.GetInvite().GetPayload())
				if err != nil {
					t.Fatal(err)
				}
				s.Invite.Sig = sig
			})
			if err := run.Close(); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an invite of another tenant that an admin key of the head signed", is: bundle.ErrScope, serve: func(t *testing.T, w *inviteWorld) {
			inviteKey, _ := ed25519Signer(t)
			now := uint64(w.clock.Now().Unix()) //nolint:gosec // G115: the test clock is after 1970
			inviteID := strings.Repeat("ab", 16)
			commit, err := agentdoc.Commitment(agentdoc.FlowAgentInvite, otherTenant, inviteID, bytes.Repeat([]byte{1}, agentdoc.NonceSize), nil)
			if err != nil {
				t.Fatal(err)
			}
			inv := agentdoc.Invite{
				Agent: inviteAgent, Expires: now + uint64(join.InviteLife/time.Second), InviteID: inviteID,
				InviteKey: keyLine(inviteKey.PublicKey()), Tenant: otherTenant, TS: now,
				Commits: canon.NewList(agentdoc.CommitEntry{Commit: commit, Device: "phone"}),
			}
			doc, err := canon.Encode(inv)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := sshsig.Sign(w.phone, agentdoc.NamespaceInvite, doc)
			if err != nil {
				t.Fatal(err)
			}
			w.inv.mu.Lock()
			defer w.inv.mu.Unlock()
			w.inv.stored[inv.InviteID] = &ownerv1.StoredInvite{
				Invite: &commonv1.Signed{Payload: doc, Sig: sig}, State: ownerv1.InviteState_INVITE_STATE_JOINED, Seal: []byte("a seal"),
				Join: &commonv1.Entry{Object: []byte("a join"), Sigs: [][]byte{[]byte("a signature"), []byte("another")}},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newInviteWorld(t)
			tc.serve(t, w)
			w.in.type_("ABCDEFGH\n")
			if err := w.publisher().ApproveAgent(t.Context(), w.name); !errors.Is(err, tc.is) {
				t.Fatalf("ApproveAgent = %v, want %v", err, tc.is)
			}
			calls, _, cancels := w.inv.snapshot()
			if slices.Contains(calls, "RevealInvite") || len(cancels) != 0 || strings.Contains(w.out.String(), codePrompt) {
				t.Errorf("the service took %v and the cancels %v, and the owner was asked for a code = %v, want no reveal, no cancel and no question", calls, cancels, strings.Contains(w.out.String(), codePrompt))
			}
		})
	}
}

func TestAnInviteLeftOpenByAgentAddIsApprovedByAgentApprove(t *testing.T) {
	t.Parallel()
	w, _ := newAgentAddWorld(t)
	var token bytes.Buffer
	w.admin.Out = &token
	w.joinsAtTheFirstWait(t, &token, func(string) string { return "ZZZZ-ZZZZ" }, "", nil)
	left := []string{"The invite stays open until ", ", and tilism agent approve " + inviteAgent + " can approve it"}
	if err := w.publisher().AddAgent(t.Context(), w.name); err == nil || !errors.Is(err, localstate.ErrNoCode) || !strings.Contains(err.Error(), left[0]) || !strings.Contains(err.Error(), left[1]) {
		t.Fatalf("AddAgent = %v, want %v after 1 code that differs, which says %q", err, localstate.ErrNoCode, left)
	}
	if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 {
		t.Fatalf("agent add cancelled %v, want the invite left open", cancels)
	}
	w.inv.mu.Lock()
	code := w.code
	w.inv.mu.Unlock()
	asked := w.out.Len()
	w.in.type_("ZZZZ-ZZZZ\n" + code[:4] + "-" + code[4:] + "\ny\n")
	if err := w.publisher().ApproveAgent(t.Context(), w.name); err != nil {
		t.Fatalf("ApproveAgent = %v\n%s", err, w.out)
	}
	if told := w.out.String()[asked:]; !strings.Contains(told, "This device takes 1 more before it cancels the invite") {
		t.Errorf("agent approve said:\n%s\nwant the 2nd code that differs to leave 1 more", told)
	}
	if _, held := w.headDoc(t).Agents.Get(w.name); !held {
		t.Error("the head does not hold the agent after agent approve")
	}
	if _, _, cancels := w.inv.snapshot(); len(cancels) != 0 {
		t.Errorf("the service took cancels %v, want none", cancels)
	}
}
