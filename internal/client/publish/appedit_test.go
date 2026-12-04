package publish

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	changeID      = "o-00112233445566778899aabbccddeeff"
	otherChangeID = "o-ffeeddccbbaa99887766554433221100"
)

func (rw *revokeWorld) ownerChange(t *testing.T, action ownerv1.OwnerChangeAction, agent string) ownerchange.Change {
	t.Helper()
	listed := &ownerv1.OwnerChange{
		Id: changeID, Ts: uint64(rw.now.Unix()), State: ownerv1.RequestState_REQUEST_STATE_PENDING, //nolint:gosec // G115: the clock is after 1970
		Action: action, Agent: proto.String(agent), As: proto.String("deploy"),
		On: []string{botServer}, SessionKey: "SHA256:mdW5ANCr4nE91OeGshvvpZAxcd7GrGSX2Y1JgmZxKJI",
	}
	if action == ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE {
		listed.As, listed.On = nil, nil
	}
	c, err := ownerchange.Parse(listed)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (rw *revokeWorld) buildOf(c ownerchange.Change) AppEdit {
	return func(_ context.Context, _ *svc.Service, _ coordinator.Signer, _ string, head policydoc.Doc) (ownerchange.Edit, error) {
		return ownerchange.Build(head, c, rw.now)
	}
}

func TestPublishAppEditPublishesAnOwnerChangeOnceAndARerunEndsAlready(t *testing.T) {
	t.Parallel()
	rw := newRevokeWorld(t)
	c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE, botName)
	version, signed := rw.headDoc(t).Version, len(rw.asked(t))
	res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c))
	if err != nil {
		t.Fatalf("PublishAppEdit: %v", err)
	}
	if want := []keys.StagedChange{policyEdit}; res.Waiting != "" || res.Policy == nil || res.Policy.Version != version+1 || !slices.Equal(res.Changes, want) {
		t.Errorf("PublishAppEdit = %+v, want version %d published with %v", res, version+1, want)
	}
	if got := rw.signedSince(t, signed); !slices.Contains(got, "sign-publish") {
		t.Errorf("the helper was asked %v, want a sign-publish", got)
	}
	if !c.HeldBy(rw.headDoc(t)) {
		t.Error("the coordinator's head does not hold the change after the publish")
	}
	signed = len(rw.asked(t))
	if _, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c)); !errors.Is(err, ownerchange.ErrAlready) {
		t.Errorf("the rerun = %v, want %v", err, ownerchange.ErrAlready)
	}
	if got := rw.signedSince(t, signed); len(got) != 0 {
		t.Errorf("the rerun asked the helper %v, want nothing", got)
	}
}

func postFails([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	return nil, errors.New("the store is down")
}

func refusedForQuorum([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	quorum := ownerv1.Refusal_REFUSAL_QUORUM
	return &ownerv1.OwnerServicePostRecordsResponse{Results: []*ownerv1.RecordResult{{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &quorum}}}, nil
}

func TestPublishAppEditRevokesAnAgentOnlyOnceTheOwnerApproved(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		threshold uint64
		noVerdict bool
		err       error
		says      string
		held      int
		published bool
	}{
		{name: "an approved removal", published: true},
		{name: "a removal whose revocation gets no verdict", noVerdict: true, err: ErrRecordHeld, held: 1, published: true,
			says: `"` + botName + `" is removed from your policy. Its revocation is saved on this device and will be sent the next time you publish.`},
		{name: "a removal that waits for co-signers whose revocation gets no verdict", threshold: 2, noVerdict: true, err: ErrRecordHeld, held: 1,
			says: `"` + botName + `" will be removed from your policy once your other admin keys sign. Its revocation is saved on this device and will be sent then.`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rw := newRevokeWorld(t, func(d *policydoc.Doc) { d.AdminThreshold = max(tc.threshold, 1) })
			if tc.noVerdict {
				answer := postFails
				rw.co.answerRecords.Store(&answer)
			}
			c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE, botName)
			version, signed := rw.headDoc(t).Version, len(rw.asked(t))
			rw.co.forgetCalls()
			res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c))
			if !errors.Is(err, tc.err) || (err != nil && !strings.HasPrefix(err.Error(), tc.says)) {
				t.Fatalf("PublishAppEdit = %v, want %v saying %q", err, tc.err, tc.says)
			}
			calls := []string{"records 1"}
			if tc.published {
				calls = append(calls, "policy")
			}
			if len(rw.co.posted) != 1 || len(rw.unposted(t)) != tc.held || rw.postedNamespace(t, 0) != bundle.NamespaceRevokeAgent || !slices.Equal(rw.co.callOrder(), calls) {
				t.Errorf("the coordinator was called %v and took %d records, and this device holds %d, want %v with 1 agent record and %d held", rw.co.callOrder(), len(rw.co.posted), len(rw.unposted(t)), calls, tc.held)
			}
			switch {
			case !tc.published && (res.Waiting != WaitCoSigners || !rw.pending(t)):
				t.Errorf("PublishAppEdit = %+v, want the pair kept for %s", res, WaitCoSigners)
			case tc.published && (res.Policy == nil || res.Policy.Version != version+1 || !c.HeldBy(rw.headDoc(t))):
				t.Errorf("PublishAppEdit = %+v, want version %d published without the agent", res, version+1)
			}
			if got := rw.signedSince(t, signed); !slices.Equal(got, []string{"sign-publish"}) {
				t.Errorf("the helper was asked %v, want the publish alone, since the record takes no touch", got)
			}
		})
	}
}

func TestPublishAppEditEndsAsADeclineWhenTheRevocationFails(t *testing.T) {
	t.Parallel()
	answer := func(rw *revokeWorld, a func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error)) {
		rw.co.answerRecords.Store(&a)
	}
	tests := []struct {
		name      string
		threshold uint64
		during    func(t *testing.T, rw *revokeWorld)
		asked     bool
		approved  bool
		posted    int
	}{
		{name: "a prompt that the owner declines", asked: true, during: func(t *testing.T, rw *revokeWorld) {
			rw.helper.set(t, signertest.FaultEnv, signertest.FaultDecline)
		}},
		{name: "a read key that won't open after the build", during: func(t *testing.T, rw *revokeWorld) {
			rw.readKeyStore(t).OpenErr = errors.New("the read key is locked")
		}},
		{name: "a record that the service refuses", asked: true, approved: true, posted: 1, during: func(_ *testing.T, rw *revokeWorld) { answer(rw, refusedForQuorum) }},
		{name: "a refused record of a pair that waits for co-signers", threshold: 2, asked: true, approved: true, posted: 1, during: func(_ *testing.T, rw *revokeWorld) {
			answer(rw, refusedForQuorum)
		}},
		{name: "an owner record whose touch the owner declines", asked: true, approved: true, during: func(t *testing.T, rw *revokeWorld) {
			rw.co.listFails.Store(true)
			rw.helper.set(t, signertest.FaultEnv, signertest.FaultOwnerDenied)
		}},
		{name: "a record that can be neither kept nor posted", asked: true, approved: true, posted: 1, during: func(t *testing.T, rw *revokeWorld) {
			blockHeldStore(t, rw.world)
			answer(rw, postFails)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rw := newRevokeWorld(t, func(d *policydoc.Doc) { d.AdminThreshold = max(tc.threshold, 1) })
			c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE, botName)
			file := filepath.Join(rw.paths.Owner, policyFile)
			before, version, signed := readFile(t, file), rw.headDoc(t).Version, len(rw.asked(t))
			docs := rw.heldGrants(t)
			build := func(ctx context.Context, service *svc.Service, read coordinator.Signer, tenant string, head policydoc.Doc) (ownerchange.Edit, error) {
				tc.during(t, rw)
				return rw.buildOf(c)(ctx, service, read, tenant, head)
			}
			res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, build)
			if err == nil || errors.Is(err, ErrRecordHeld) || strings.Contains(err.Error(), "nothing changed") != tc.approved {
				t.Fatalf("PublishAppEdit = %v, want a failure that is no held record and says that nothing changed = %v", err, tc.approved)
			}
			if res.Policy != nil || readFile(t, file) != before || rw.pending(t) || rw.headDoc(t).Version != version || len(rw.co.posted) != tc.posted {
				t.Errorf("PublishAppEdit = %+v with a kept pair %v and %d records posted, want nothing published, nothing kept, %d posted and policy.yaml as it was", res, rw.pending(t), len(rw.co.posted), tc.posted)
			}
			if got := rw.heldGrants(t); got != docs {
				t.Errorf("this device holds %d grants documents of %s, want the %d that it held before", got, botServer, docs)
			}
			if got := rw.signedSince(t, signed); slices.Contains(got, "sign-publish") != tc.asked {
				t.Errorf("the helper was asked %v, want a sign-publish = %v", got, tc.asked)
			}
		})
	}
}

func (rw *revokeWorld) keepOwedPair(t *testing.T, c ownerchange.Change) {
	t.Helper()
	signertest.NeedVerifier(t)
	baseline := t.TempDir()
	rw.helper.set(t, signertest.StateEnv, baseline)
	if err := signertest.HoldBaseline(baseline, rw.co.head.GetObject()); err != nil {
		t.Fatal(err)
	}
	refused := refusedForQuorum
	rw.co.answerRecords.Store(&refused)
	file := filepath.Join(rw.paths.Owner, policyFile)
	before := readFile(t, file)
	_, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c))
	if err == nil || !strings.Contains(err.Error(), "The next step is tilism approve "+changeID) || !strings.Contains(err.Error(), "the next tilism approve "+changeID+" or tilism publish posts the revocation") {
		t.Fatalf("PublishAppEdit = %v, want the rerun as the next step and the runs that post the revocation first", err)
	}
	rw.co.answerRecords.Store(nil)
	if kept := rw.kept(t); kept.Revoke != botName || kept.RevokeKey != rw.botLine || readFile(t, file) == before {
		t.Fatalf("the pair owes the revocation of %q for %q, and policy.yaml changed: %v, want the pair kept owing %q's key and policy.yaml without it", kept.Revoke, kept.RevokeKey, readFile(t, file) != before, botName)
	}
}

func (rw *revokeWorld) landOwedPair(t *testing.T, c ownerchange.Change) {
	t.Helper()
	lost := func() error {
		rw.co.down.Store(true)
		return errors.New("the answer is lost")
	}
	rw.co.afterStore.Store(&lost)
	if _, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c)); err == nil {
		t.Fatal("the approval whose answer was lost succeeded")
	}
	rw.co.afterStore.Store(nil)
	rw.co.down.Store(false)
	if err := markChange(t.Context(), filepath.Join(rw.paths.Owner, localstate.PendingPublishFile), func(kept *changes.Change) { kept.Revoke, kept.RevokeKey = botName, rw.botLine }); err != nil {
		t.Fatal(err)
	}
}

func (rw *revokeWorld) kept(t *testing.T) changes.Change {
	t.Helper()
	kept, err := changes.Read(t.Context(), filepath.Join(rw.paths.Owner, localstate.PendingPublishFile))
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

func TestAnOwedPairHasItsRevocationPaidBeforeAnyRunSendsDropsOrCancelsIt(t *testing.T) {
	t.Parallel()
	approve := func(t *testing.T, rw *revokeWorld, c ownerchange.Change) error {
		_, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c))
		return err
	}
	publishJSON := func(t *testing.T, rw *revokeWorld, _ ownerchange.Change) error {
		_, err := rw.publishApp(t, "")
		return err
	}
	tests := []struct {
		name    string
		keep    func(rw *revokeWorld, t *testing.T, c ownerchange.Change)
		before  func(t *testing.T, rw *revokeWorld)
		run     func(t *testing.T, rw *revokeWorld, c ownerchange.Change) error
		err     error
		says    string
		revokes bool
		sent    bool
		keeps   bool
	}{
		{name: "a rerun of the approval", keep: (*revokeWorld).keepOwedPair, run: approve, revokes: true, sent: true},
		{name: "a rerun of the approval on a head that moved", keep: (*revokeWorld).keepOwedPair,
			before: func(t *testing.T, rw *revokeWorld) { rw.anotherDevicePublishes(t) }, run: approve, err: ErrRevokedPolicyWaits, revokes: true},
		{name: "publish --json", keep: (*revokeWorld).keepOwedPair, run: publishJSON, revokes: true, sent: true},
		{name: "tilism publish", keep: (*revokeWorld).keepOwedPair, run: func(t *testing.T, rw *revokeWorld, _ ownerchange.Change) error {
			return rw.publish(t)
		}, revokes: true, sent: true},
		{name: "a key removal that sends the earlier pair first", keep: (*revokeWorld).keepOwedPair, run: func(t *testing.T, rw *revokeWorld, _ ownerchange.Change) error {
			return rw.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
				m, err := rw.publisher().OpenRemoval(t.Context(), paths, s)
				if err != nil {
					return err
				}
				return m.earlierPairFirst(t.Context())
			})
		}, err: ErrRemovalBuildAgain, revokes: true, sent: true},
		{name: "tilism change cancel", keep: (*revokeWorld).keepOwedPair, run: func(t *testing.T, rw *revokeWorld, _ ownerchange.Change) error {
			digits, err := changes.ParseID(rw.kept(t).ID())
			if err != nil {
				t.Fatal(err)
			}
			return rw.publisher().CancelChange(t.Context(), digits)
		}, revokes: true},
		{name: "a head that another device took the agent out of", keep: (*revokeWorld).keepOwedPair, before: func(t *testing.T, rw *revokeWorld) {
			rw.phonePublishes(t, func(d *policydoc.Doc) {
				// The phone's expiry, 1 second below the head's, keeps its policy apart from the pair's, whose expiry never is, so no
				// timing of the build makes the 2 policies 1 document.
				d.Agents, d.Grants, d.Expires = entries[policydoc.Agent](t), policydoc.NewList[policydoc.Grant](), d.Expires-1
			})
		}, run: publishJSON},
		{name: "a head that another device gave the agent another key in", keep: (*revokeWorld).keepOwedPair, before: func(t *testing.T, rw *revokeWorld) {
			rw.phonePublishes(t, func(d *policydoc.Doc) {
				d.Agents, d.Expires = entries(t, policydoc.Entry[policydoc.Agent]{Name: botName, Value: policydoc.Agent{Key: keyLineOf(t)}}), d.Expires+2
			})
		}, run: publishJSON},
		{name: "a pair that landed after its revocation went out and the clear of its debt failed", keep: (*revokeWorld).landOwedPair, run: approve,
			err: errAny, says: "1 of its servers got no access rules"},
		{name: "a send of the pair that no payment came before", keep: (*revokeWorld).keepOwedPair, run: func(t *testing.T, rw *revokeWorld, _ ownerchange.Change) error {
			return rw.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
				service, err := s.Service()
				if err != nil {
					return err
				}
				p := rw.publisher()
				pl, _, err := p.readyPlan(t.Context(), paths, service, s, true)
				if err != nil {
					return err
				}
				_, err = p.keptChange(t.Context(), filepath.Join(paths.Owner, localstate.PendingPublishFile), *s, pl, rw.kept(t))
				return err
			})
		}, err: errOwedAtSend, keeps: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rw := newRevokeWorld(t)
			c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE, botName)
			tc.keep(rw, t, c)
			if tc.before != nil {
				tc.before(t, rw)
			}
			file := filepath.Join(rw.paths.Owner, policyFile)
			yaml, signed := readFile(t, file), len(rw.asked(t))
			rw.co.forgetCalls()
			err := tc.run(t, rw, c)
			if (tc.err == nil) != (err == nil) || (!errors.Is(tc.err, errAny) && !errors.Is(err, tc.err)) || (err != nil && !strings.Contains(err.Error(), tc.says)) ||
				(err != nil && strings.Contains(err.Error(), "has no agent")) {
				t.Fatalf("the run = %v, want %v saying %q and no revocation built on a head without the agent", err, tc.err, tc.says)
			}
			calls := rw.co.callOrder()
			record, policy := slices.Index(calls, "records 1"), slices.Index(calls, "policy")
			if (record >= 0) != tc.revokes || (policy >= 0) != tc.sent || (tc.sent && record > policy) {
				t.Errorf("the run called the coordinator %v, want the agent record %v and a policy after it %v", calls, tc.revokes, tc.sent)
			}
			if tc.revokes && rw.postedNamespace(t, len(rw.co.posted)-1) != bundle.NamespaceRevokeAgent {
				t.Errorf("the posted record is not the agent record of %q", botName)
			}
			if rw.pending(t) != tc.keeps || (tc.keeps && rw.kept(t).Revoke != botName) || readFile(t, file) != yaml {
				t.Errorf("a pair is kept: %v, and policy.yaml changed: %v, want a pair kept owing the revocation = %v and policy.yaml as the first run left it", rw.pending(t), readFile(t, file) != yaml, tc.keeps)
			}
			if got := rw.signedSince(t, signed); slices.Contains(got, "sign-publish") {
				t.Errorf("the run asked the helper %v, and the kept pair is signed already", got)
			}
		})
	}
}

func (rw *revokeWorld) heldGrants(t *testing.T) int {
	t.Helper()
	c, _, err := held.Load(rw.paths.Owner, tenant, botServer)
	if err != nil {
		return 0
	}
	return len(c.Grants)
}

func TestPublishAppEditSaysWhatBecameOfARevocationThatWentOutWhenThePolicyDidNot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		setup   func(t *testing.T, rw *revokeWorld)
		err     error
		waiting string
		says    string
	}{
		{"a head that moved after the revocation was posted", func(t *testing.T, rw *revokeWorld) {
			rw.co.refuse.Store(true)
			rw.anotherDevicePublishes(t)
		}, ErrRevokedPolicyWaits, WaitHeadMoved, "is posted to the coordination service. Your policy changed on another device, so the policy without the agent was not published and policy.yaml is restored"},
		{"a head that gave the agent another key after the run followed it", func(t *testing.T, rw *revokeWorld) {
			rw.co.refuse.Store(true)
			rw.phonePublishes(t, func(d *policydoc.Doc) {
				d.Agents, d.Expires = entries(t, policydoc.Entry[policydoc.Agent]{Name: botName, Value: policydoc.Agent{Key: keyLineOf(t)}}), d.Expires+2
			})
		}, ErrRevokedPolicyWaits, WaitHeadMoved, "is posted to the coordination service"},
		{"a send that failed after the revocation was held", func(_ *testing.T, rw *revokeWorld) {
			answer := postFails
			rw.co.answerRecords.Store(&answer)
			rw.co.downPublish.Store(true)
		}, errAny, "", "is saved on this device. The coordination service gave its post no verdict"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rw := newRevokeWorld(t)
			c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_AGENT_REMOVE, botName)
			build := func(ctx context.Context, service *svc.Service, read coordinator.Signer, tenant string, head policydoc.Doc) (ownerchange.Edit, error) {
				tc.setup(t, rw)
				return rw.buildOf(c)(ctx, service, read, tenant, head)
			}
			res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, build)
			if err == nil || errors.Is(err, ErrRecordHeld) || (!errors.Is(tc.err, errAny) && !errors.Is(err, tc.err)) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("PublishAppEdit = %v, want %v saying %q", err, tc.err, tc.says)
			}
			if res.Waiting != tc.waiting || res.Policy != nil || len(rw.co.posted) != 1 {
				t.Fatalf("PublishAppEdit = %+v with %d records posted, want %q, no policy and the 1 record", res, len(rw.co.posted), tc.waiting)
			}
			kind := bundle.KindRevokeAgent
			if rw.postedNamespace(t, 0) == bundle.NamespaceRevokeOwner {
				kind = bundle.KindRevokeOwner
			}
			if got := targets(rw.postedRevocation(t, 0, kind)); !slices.Contains(got, bundle.Target{Key: rw.botLine}) {
				t.Errorf("the record revokes %+v, want the key %s that the head the run built on gives the agent", got, rw.botLine)
			}
			if kept, err := changes.Read(t.Context(), filepath.Join(rw.paths.Owner, localstate.PendingPublishFile)); err == nil && kept.Revoke != "" {
				t.Errorf("the kept pair owes the revocation of %q, which went out, want it free for tilism publish", kept.Revoke)
			}
		})
	}
}

func TestPublishAppEditBuildsOnlyOnAHeadThatTheRunFollowed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		world func(t *testing.T) *world
		err   error
	}{
		{"before the first publish", func(t *testing.T) *world { return newWorld(t, "", nil) }, errNoHeadToEdit},
		{"after a publish whose answer was lost", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.writePolicy(t, changedFile)
			lost := func() error { return errors.New("the answer is lost") }
			w.co.afterStore.Store(&lost)
			if err := w.publish(t); err == nil {
				t.Fatal("the publish whose answer was lost succeeded")
			}
			w.co.afterStore.Store(nil)
			return w
		}, errAdoptedFirst},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			signed, built := len(w.asked(t)), false
			build := func(context.Context, *svc.Service, coordinator.Signer, string, policydoc.Doc) (ownerchange.Edit, error) {
				built = true
				return ownerchange.Edit{}, nil
			}
			if _, err := w.publisher().PublishAppEdit(t.Context(), changeID, build); !errors.Is(err, tc.err) || built {
				t.Errorf("PublishAppEdit = %v and built %v, want %v before the build", err, built, tc.err)
			}
			if got := w.signedSince(t, signed); len(got) != 0 {
				t.Errorf("the helper was asked %v, want nothing", got)
			}
		})
	}
}

func TestPublishAppEditRestoresPolicyYAMLWhenTheHeadMoved(t *testing.T) {
	t.Parallel()
	rw := newRevokeWorld(t)
	c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE, botName)
	file := filepath.Join(rw.paths.Owner, policyFile)
	before := readFile(t, file)
	build := func(_ context.Context, _ *svc.Service, _ coordinator.Signer, _ string, head policydoc.Doc) (ownerchange.Edit, error) {
		rw.co.refuse.Store(true)
		rw.anotherDevicePublishes(t)
		return ownerchange.Build(head, c, rw.now)
	}
	res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, build)
	if err != nil || res.Waiting != WaitHeadMoved || res.Policy != nil {
		t.Errorf("PublishAppEdit = %+v, %v, want %s with no policy and no error", res, err, WaitHeadMoved)
	}
	if readFile(t, file) != before || rw.pending(t) {
		t.Errorf("policy.yaml is %q and a pair is kept: %v, want the file restored and no pair", readFile(t, file), rw.pending(t))
	}
}

func (rw *revokeWorld) keepEditOf(t *testing.T, id string, c ownerchange.Change) {
	t.Helper()
	rw.co.downPublish.Store(true)
	if _, err := rw.publisher().PublishAppEdit(t.Context(), id, rw.buildOf(c)); err == nil {
		t.Fatal("a publish succeeded against a coordinator that refuses to take a policy")
	}
	rw.co.downPublish.Store(false)
}

func TestPublishAppEditSendsThePairThatAnEarlierRunOfTheSameIDKept(t *testing.T) {
	t.Parallel()
	rw := newRevokeWorld(t)
	c := rw.ownerChange(t, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE, botName)
	version := rw.headDoc(t).Version
	rw.keepEditOf(t, changeID, c)
	signed := len(rw.asked(t))
	res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(c))
	if err != nil || res.Waiting != "" || res.Policy == nil || res.Policy.Version != version+1 {
		t.Fatalf("the rerun = %+v, %v, want version %d published", res, err, version+1)
	}
	if got := rw.signedSince(t, signed); slices.Contains(got, "sign-publish") {
		t.Errorf("the rerun asked the helper %v, and the kept pair is signed already", got)
	}
	if !c.HeldBy(rw.headDoc(t)) {
		t.Error("the coordinator's head does not hold the change after the rerun")
	}
}

func TestPublishAppEditSignsAndWritesNothingBesideAStagedChangeOrAStop(t *testing.T) {
	t.Parallel()
	give, take := ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_GIVE, ownerv1.OwnerChangeAction_OWNER_CHANGE_ACTION_ACCESS_TAKE
	tests := []struct {
		name   string
		action ownerv1.OwnerChangeAction
		agent  string
		setup  func(t *testing.T, rw *revokeWorld) []keys.StagedChange
		err    error
	}{
		{"a give to an agent that the head lacks", give, "mallory", nil, ownerchange.StopNoAgent},
		{"a take beside a staged key", take, botName, func(t *testing.T, rw *revokeWorld) []keys.StagedChange {
			rw.stageKey(t, "tablet")
			return []keys.StagedChange{rw.keyAdd(t, "tablet")}
		}, nil},
		{"a take beside a kept pair", take, botName, func(t *testing.T, rw *revokeWorld) []keys.StagedChange {
			rw.writePolicy(t, strings.Replace(rw.original, "roles:\n", "roles:\n  ops: {account: ops}\n", 1))
			rw.co.downPublish.Store(true)
			if err := rw.publisher().Publish(t.Context()); err == nil {
				t.Fatal("a publish succeeded against a coordinator that refuses to take a policy")
			}
			rw.co.downPublish.Store(false)
			rw.writePolicy(t, rw.original)
			return []keys.StagedChange{policyEdit}
		}, nil},
		{"a take beside the pair that another owner change's run kept", take, botName, func(t *testing.T, rw *revokeWorld) []keys.StagedChange {
			rw.keepEditOf(t, otherChangeID, rw.ownerChange(t, take, botName))
			return []keys.StagedChange{policyEdit}
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rw := newRevokeWorld(t)
			var want []keys.StagedChange
			if tc.setup != nil {
				want = tc.setup(t, rw)
			}
			file := filepath.Join(rw.paths.Owner, policyFile)
			before, signed, kept := readFile(t, file), len(rw.asked(t)), rw.pending(t)
			res, err := rw.publisher().PublishAppEdit(t.Context(), changeID, rw.buildOf(rw.ownerChange(t, tc.action, tc.agent)))
			if !errors.Is(err, tc.err) || res.Policy != nil || !slices.Equal(res.Changes, want) {
				t.Errorf("PublishAppEdit = %+v, %v, want no policy, changes %v and %v", res, err, want, tc.err)
			}
			if tc.setup != nil && res.Waiting != WaitOtherChanges {
				t.Errorf("waiting = %q, want %q", res.Waiting, WaitOtherChanges)
			}
			if got := rw.signedSince(t, signed); len(got) != 0 || readFile(t, file) != before || rw.pending(t) != kept {
				t.Errorf("the run asked the helper %v, changed policy.yaml or the kept pair, and it may do none", got)
			}
		})
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own state directory
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
