package publish

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestStep1OfARecoveryTakes(t *testing.T) {
	t.Parallel()
	head, at := linkedHead(t)
	now := time.Unix(1_900_000_000, 0)
	hash := func(b string) string { return "sha256:" + strings.Repeat(b, 64) }
	drops, publish, other := hash("d"), hash("e"), hash("f")
	live := now.Unix() + 3600
	atop := func(version uint64, previous string, expires int64) policydoc.Doc {
		return policydoc.Doc{Version: version, Previous: previous, Expires: expires}
	}
	sentDrops, sentPublish := &resends{}, &resends{}
	sentDrops.sentPublish(drops)
	sentPublish.sentPublish(publish)
	tests := []struct {
		name     string
		rec      keys.Recovery
		policies recordedPolicies
		held     *signer.Held
		sent     *resends
		want     stepKind
		wantErr  error
	}{
		{name: "drops on the head below are sent again",
			rec:      keys.Recovery{Drops: &keys.RecordedDrops{Version: 6, Hash: drops, Signed: true}},
			policies: recordedPolicies{drops: atop(6, head.Hash(), live)}, want: stepResendDrops},
		{name: "drops 2 versions above the head stop as behind, naming them (G1)",
			rec:      keys.Recovery{Drops: &keys.RecordedDrops{Version: 7, Hash: drops, Signed: true}},
			policies: recordedPolicies{drops: atop(7, other, live)}, wantErr: errRecoverHeadBehind},
		{name: "expired drops on the head below are dead before any resend (G2)",
			rec:      keys.Recovery{Drops: &keys.RecordedDrops{Version: 6, Hash: drops, Signed: true}},
			policies: recordedPolicies{drops: atop(6, head.Hash(), now.Unix())}, want: stepLetGoDrops},
		{name: "drops at the head's version with another hash are dead with the publish built on them (G3)",
			rec: keys.Recovery{Drops: &keys.RecordedDrops{Version: 5, Hash: drops, Signed: true},
				Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{drops: atop(5, head.Doc().Previous, live), publish: atop(6, drops, live)}, want: stepLetGoDrops},
		{name: "drops that follow another document than the head are dead (G4)",
			rec:      keys.Recovery{Drops: &keys.RecordedDrops{Version: 6, Hash: drops, Signed: true}},
			policies: recordedPolicies{drops: atop(6, other, live)}, want: stepLetGoDrops},
		{name: "policy none kills a publish that the helper stored (G5)",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, held: &signer.Held{}, want: stepLetGoPublish},
		{name: "policy none is no test of a publish signed each on its own (G6)",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish, EachAlone: true}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, held: &signer.Held{}, want: stepResendPublish},
		{name: "drops that this run sent stop on the same head as drops that did not land (G7)",
			rec:      keys.Recovery{Drops: &keys.RecordedDrops{Version: 6, Hash: drops, Signed: true}},
			policies: recordedPolicies{drops: atop(6, head.Hash(), live)}, sent: sentDrops, wantErr: errAppRecoverLostHeld},
		{name: "a publish that this run sent and the helper matched names the forget (G8)",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, held: &signer.Held{Version: 6, Hash: publish},
			sent: sentPublish, wantErr: errRecoverHelperForget},
		{name: "the helper's recovery baseline at the publish sends it again",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, held: &signer.Held{Recovery: true, Version: 6, Hash: publish},
			want: stepResendPublish},
		{name: "a helper that verified a policy above the publish is a service behind it and sends nothing (G20)",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, held: &signer.Held{Version: 7, Hash: other},
			wantErr: errRecoverHeadBehind},
		{name: "a helper that does not take follow stops a publish that it stored (G21)",
			rec:      keys.Recovery{Publish: &keys.RecordedPublish{Version: 6, Hash: publish}},
			policies: recordedPolicies{publish: atop(6, head.Hash(), live)}, wantErr: errAny},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			view := recoveryView{head: head, chain: signer.LinksOf(signer.Chain{Head: 5, HeadHash: head.Hash(), At: at})}
			if tc.held != nil {
				view.held, view.heldKnown = *tc.held, true
			}
			got, err := stepOf(t.Context(), tc.rec, tc.policies, view, now, cmp.Or(tc.sent, &resends{}))
			if !wrapsOnly(err, tc.wantErr) || (err == nil && got.kind != tc.want) {
				t.Errorf("stepOf = %d, %v, want %d, or the stop that wraps %v alone", got.kind, err, tc.want, tc.wantErr)
			}
		})
	}
}

func linkedHead(t *testing.T) (policydoc.Parsed, func(uint64) (signer.Entry, error)) {
	t.Helper()
	signer4, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	doc := policydoc.Doc{
		Tenant: tenant, Version: 4, Previous: "sha256:" + strings.Repeat("ab", 32), Expires: 2_000_000_000,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: lineOf(signer4.PublicKey()), Label: "recovery", Kind: policydoc.KindRecovery}), AdminThreshold: 1,
	}
	raw4, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	doc.Version, doc.Previous = 5, policydoc.Hash(raw4)
	raw5, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(signer4, policydoc.Namespace, raw5)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := signertest.JudgeVerifier(t).VerifyAll(t.Context(), []ssh.PublicKey{signer4.PublicKey()}, policydoc.Namespace, raw5, [][]byte{sig}, 1)
	if err != nil {
		t.Fatal(err)
	}
	head, err := policydoc.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	return head, func(version uint64) (signer.Entry, error) {
		if version == 4 {
			return signer.Entry{Doc: raw4}, nil
		}
		return signer.Entry{Doc: raw5}, nil
	}
}

func TestAGrantsDocumentAnsweredInARunIsNotSentAgainInIt(t *testing.T) {
	t.Parallel()
	recorded := []keys.RecordedGrants{{Server: "web1", Hash: "sha256:" + strings.Repeat("1", 64)}, {Server: "web2", Hash: "sha256:" + strings.Repeat("2", 64)}}
	var sent resends
	sent.answered(recorded[0].Hash)
	if got := sent.unanswered(recorded); !slices.Equal(got, recorded[1:]) {
		t.Errorf("after web1's answer the run sends %v, want web2's document alone", got)
	}
}

var errAny = errors.New("any stop")

func wrapsOnly(err, want error) bool {
	if want == nil {
		return err == nil
	}
	wraps := func(s error) bool { return errors.Is(err, s) }
	others := slices.DeleteFunc([]error{errRecoverHeadBehind, errRecoverHelperForget, errAppRecoverLostHeld}, func(s error) bool { return errors.Is(want, s) })
	if errors.Is(want, errAny) {
		return err != nil && !slices.ContainsFunc(others, wraps)
	}
	return wraps(want) && !slices.ContainsFunc(others, wraps)
}

func TestTheRecoveryAfterFollow(t *testing.T) {
	t.Parallel()
	refuseGrants := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		why := ownerv1.Refusal_REFUSAL_QUORUM
		return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	grantsDown := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		return nil, errors.New("the grants upload is down")
	}
	recordsDown := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the records upload is down")
	}
	tests := []struct {
		name       string
		setup      func(a *appRecovery)
		yes, rerun func(t *testing.T, f *followRun)
		check      func(t *testing.T, f *followRun, yes, rerun error)
	}{
		{name: "a run from the yes to the close sends each grants document and the cut once (G22)",
			yes: func(t *testing.T, f *followRun) { f.a.app.set(t, signertest.StateEnv, t.TempDir()) },
			check: func(t *testing.T, f *followRun, yes, _ error) {
				if yes != nil || len(f.co.grants) != 2 || !slices.Equal(f.yesPosted, slices.Concat(f.others, f.cuts)) {
					t.Errorf("the yes = %v, sent %d grants documents and posted %v, want the close after web1's document of the drops and of the recovery publish and the records %v, then the cut %v, once each",
						yes, len(f.co.grants), f.yesPosted, f.others, f.cuts)
				}
			}},
		{name: "a refused grants document goes on and a stored one clears its server (G12, G14)",
			yes:   func(_ *testing.T, f *followRun) { f.co.answerGrants.Store(&refuseGrants) },
			rerun: func(*testing.T, *followRun) {},
			check: func(t *testing.T, f *followRun, yes, rerun error) {
				if !errors.Is(yes, errAppRecoverNoRecoveryCall) || !slices.Equal(f.yesPosted, slices.Concat(f.others, f.cuts)) || !slices.Equal(f.yesState.Recovery.Refused, []string{"web1"}) {
					t.Errorf("the yes = %v, posted %v and left Refused %v on disk, want the cut %v posted and Refused [web1]", yes, f.yesPosted, f.yesState.Recovery.Refused, f.cuts)
				}
				if s := f.a.state(t); !errors.Is(rerun, errAppRecoverNoRecoveryCall) || s.Recovery.Refused != nil {
					t.Errorf("the rerun = %v and left Refused %v after web1's document was stored, want none", rerun, s.Recovery.Refused)
				}
			}},
		{name: "a stored document of the drops keeps its server's mark while a recovery publish is recorded",
			yes:   func(_ *testing.T, f *followRun) { f.co.answerGrants.Store(&refuseGrants) },
			rerun: func(t *testing.T, f *followRun) { f.a.recordPublishAboveTheDrops(t) },
			check: func(t *testing.T, f *followRun, _, rerun error) {
				if s := f.a.state(t); rerun == nil || !slices.Equal(s.Recovery.Refused, []string{"web1"}) || len(f.co.chains["web1"]) != 1 {
					t.Errorf("the rerun = %v, left Refused %v and the service holds %d documents of web1, want the drops' document stored and Refused [web1] kept", rerun, s.Recovery.Refused, len(f.co.chains["web1"]))
				}
			}},
		{name: "a failed grants upload stops before the gate, and the rerun sends it before the cut (G13, G10)",
			yes: func(_ *testing.T, f *followRun) { f.co.answerGrants.Store(&grantsDown) },
			rerun: func(_ *testing.T, f *followRun) {
				count := func(req *ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
					f.postedAtGrants = len(f.co.posted)
					if f.co.chains == nil {
						f.co.chains = map[string][]*commonv1.Entry{}
					}
					f.co.chains["web1"] = append(f.co.chains["web1"], req.GetGrants())
					hash := bundle.RecordID(req.GetGrants().GetObject())
					return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED, Hash: &hash}, nil
				}
				f.co.answerGrants.Store(&count)
			},
			check: func(t *testing.T, f *followRun, yes, rerun error) {
				if !errors.Is(yes, machine.ErrSetupWaiting) || !strings.Contains(yes.Error(), "access rules of web1") || !slices.Equal(f.yesPosted, f.others) {
					t.Errorf("the yes = %v and posted %v, want the publish wait naming web1's access rules and no cut, only %v", yes, f.yesPosted, f.others)
				}
				if posted := f.a.postedIDs(); !errors.Is(rerun, errAppRecoverNoRecoveryCall) || f.postedAtGrants != len(f.others) || !slices.Equal(posted, slices.Concat(f.others, f.cuts)) {
					t.Errorf("the rerun = %v, sent the grants document of web1 after %d records and posted %v, want it after the %d before the cut and then the cut %v",
						rerun, f.postedAtGrants, posted, len(f.others), f.cuts)
				}
			}},
		{name: "a refused cut goes on with its key saved, and a stored one clears it (G16, G18)",
			yes:   func(t *testing.T, f *followRun) { f.answerCut(t, recordRefusedWith(ownerv1.Refusal_REFUSAL_CAP), nil) },
			rerun: func(*testing.T, *followRun) {},
			check: func(t *testing.T, f *followRun, yes, rerun error) {
				want := []keys.RefusedCut{{Field: keys.CutFieldAdmin, Label: "phone", Fingerprint: f.phone}}
				if !errors.Is(yes, errAppRecoverNoRecoveryCall) || !slices.Equal(f.yesState.Recovery.CutRefused, want) {
					t.Errorf("the yes = %v and left CutRefused %v on disk, want %v", yes, f.yesState.Recovery.CutRefused, want)
				}
				if s := f.a.state(t); !errors.Is(rerun, errAppRecoverNoRecoveryCall) || s.Recovery.CutRefused != nil {
					t.Errorf("the rerun = %v and left CutRefused %v after the cut was stored, want none", rerun, s.Recovery.CutRefused)
				}
			}},
		{name: "a cut post with no verdict stops the run (G17)",
			yes: func(t *testing.T, f *followRun) { f.answerCut(t, nil, errors.New("the records upload is down")) },
			check: func(t *testing.T, f *followRun, yes, _ error) {
				if yes == nil || errors.Is(yes, errAppRecoverNoRecoveryCall) || !strings.Contains(yes.Error(), "the cut record") || f.yesState.Recovery.CutRefused != nil {
					t.Errorf("the yes = %v with CutRefused %v, want the stop at the cut with no verdict and no mark", yes, f.yesState.Recovery.CutRefused)
				}
			}},
		{name: "a failed post of a record before the drops' policy stops with that post's error",
			yes: func(_ *testing.T, f *followRun) { f.co.answerRecords.Store(&recordsDown) },
			check: func(t *testing.T, f *followRun, yes, _ error) {
				if yes == nil || errors.Is(yes, errAppRecoverLostHeld) || !strings.Contains(yes.Error(), "of the drops: ") || strings.Contains(yes.Error(), "the cut record") {
					t.Errorf("the yes = %v, want the stop of the failed post of %v, which is no head that still holds the phone", yes, f.others)
				}
			}},
		{name: "drops that this run sent and its follow found dead end the run and build no new drops in it",
			setup: expiresAtThePublish,
			yes:   func(_ *testing.T, f *followRun) { f.co.downPublish.Store(true) },
			check: func(t *testing.T, f *followRun, yes, _ error) {
				if !errors.Is(yes, errRecoverNoFurther) || stopOf(yes) != stopOther || (f.yesState.Recovery != nil && f.yesState.Recovery.Drops != nil) {
					t.Errorf("the yes = %v (stop %s) with the record %+v, want the stop of a run that its send left no further on, with the dead drops let go of", yes, stopOf(yes), f.yesState.Recovery)
				}
			}},
		{name: "landed drops under a later head that holds the lost key again stop and send nothing",
			rerun: func(t *testing.T, f *followRun) { f.a.old.recoveryKeyReadds(t, "phone") },
			check: func(t *testing.T, f *followRun, yes, rerun error) {
				d := f.yesState.Recovery.Drops
				if !errors.Is(yes, errAppRecoverNoRecoveryCall) || rerun == nil || !strings.Contains(rerun.Error(), "landed, and a later head holds a key of a lost device again") || stopOf(rerun) != stopOther || f.a.head(t).Version != d.Version+1 {
					t.Errorf("the yes = %v, and the rerun = %v (stop %s) with the head at version %d, want the stop of landed drops at version %d under the head above them, with nothing sent",
						yes, rerun, stopOf(rerun), f.a.head(t).Version, d.Version)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFollowRun(t, tc.setup)
			if tc.yes != nil {
				tc.yes(t, f)
			}
			yes := f.a.run(t)
			f.co.answerGrants.Store(nil)
			f.co.answerRecords.Store(nil)
			f.yesPosted, f.yesState = f.a.postedIDs(), f.a.state(t)
			var rerun error
			if tc.rerun != nil {
				tc.rerun(t, f)
				rerun = f.a.run(t)
			}
			tc.check(t, f, yes, rerun)
		})
	}
}

func TestDropsRefusedBesideARecordedRecoveryPublishKeepTheRecord(t *testing.T) {
	t.Parallel()
	a := newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"))
	a.signedButUnpublished(t)
	a.recordPublishAboveTheDrops(t)
	a.old.co.refuse.Store(true)
	err := a.run(t)
	if s := a.state(t); !errors.Is(err, errRecoverHelperForget) || s.Recovery.Drops == nil || s.Recovery.Publish == nil {
		t.Errorf("the rerun = %v and left the record %+v, want the stop that names the helper's forget with the drops and the recovery publish kept", err, s.Recovery)
	}
}

func (a *appRecovery) recordPublishAboveTheDrops(t *testing.T) {
	t.Helper()
	d, next := a.recordedDrops(t)
	above := next
	above.Version, above.Previous = next.Version+1, d.Hash
	raw, err := policydoc.Encode(&above)
	if err != nil {
		t.Fatal(err)
	}
	pair := &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: raw, Sigs: [][]byte{[]byte("the recovery key's"), []byte("the helper's")}},
		Keylist: &commonv1.Entry{Object: []byte("the publish's key list"), Sigs: [][]byte{[]byte("the recovery key's")}},
	}
	s := a.state(t)
	if err := s.SaveRecoveryPublish(a.paths.Owner, pair, nil, false); err != nil {
		t.Fatal(err)
	}
}

func (w *world) recoveryKeyReadds(t *testing.T, label string) {
	t.Helper()
	head, err := w.tryHeadDoc()
	if err != nil {
		t.Fatal(err)
	}
	below, err := policydoc.ParseDraft(w.co.stored[head.Version-1].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	admins := adminKeys(head)
	for _, k := range below.DraftDoc().AdminKeys.All() {
		if k.Label == label {
			admins = append(admins, k)
		}
	}
	if len(admins) == head.AdminKeys.Len() {
		t.Fatalf("version %d holds no admin key labelled %s", head.Version-1, label)
	}
	doc := head
	doc.Previous, doc.Version = policydoc.Hash(w.co.head.GetObject()), head.Version+1
	doc.AdminKeys = policydoc.NewList(admins...)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := w.tryBackupSigner()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(backup, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	w.co.put(doc.Version, &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}})
}

func expiresAtThePublish(a *appRecovery) {
	a.life = time.Hour
	var later atomic.Bool
	a.admin.Now = func() time.Time {
		if later.Load() {
			return time.Now().Add(2 * time.Hour)
		}
		return time.Now()
	}
	a.old.co.now = a.admin.Now
	expire := func() { later.Store(true) }
	a.old.co.onPublish.Store(&expire)
}

type followRun struct {
	a              *appRecovery
	co             *coordinatorFake
	others, cuts   []string
	phone          string
	yesPosted      []string
	yesState       keys.State
	postedAtGrants int
}

func newFollowRun(t *testing.T, setup func(a *appRecovery)) *followRun {
	t.Helper()
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	f := &followRun{a: newAppRecovery(t, withoutTheMac, withTheAgent(t, "bot"), withAServer(t, narrowing, sync))}
	if setup != nil {
		setup(f.a)
	}
	f.co = f.a.old.co
	f.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	f.a.confirm = f.a.dropsWait(t).Drops.Policy
	d, _ := f.a.recordedDrops(t)
	f.others, f.cuts = d.Split()
	cut, err := keys.RecoveryEntry(f.a.paths.Owner, f.cuts[0], keys.RecordEntry)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := bundle.ParseDraft(bundle.KindRevokeOwner, cut.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := draft.DraftRevocation()
	for _, target := range rev.Add.All() {
		if f.phone, err = entryFingerprint(target.Key); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *followRun) answerCut(t *testing.T, result *ownerv1.RecordResult, err error) {
	t.Helper()
	if len(f.cuts) != 1 {
		t.Fatalf("the drops hold the cuts %v, want 1", f.cuts)
	}
	answer := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for _, e := range entries {
			if bundle.RecordID(e.GetObject()) != f.cuts[0] {
				resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED})
				continue
			}
			if err != nil {
				return nil, err
			}
			resp.Results = append(resp.Results, result)
		}
		return resp, nil
	}
	f.co.answerRecords.Store(&answer)
}

func recordRefusedWith(why ownerv1.Refusal) *ownerv1.RecordResult {
	return &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}
}

func TestARecoveryBaselineThatTheChainHoldsIsFollowedToTheHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		hash      func(head policydoc.Parsed) string
		wantFroms int
		wantAsked int
		wantErr   error
	}{
		{name: "the chain's document at the baseline is followed from and the recovery is closed", hash: policydoc.Parsed.Hash, wantFroms: 1, wantAsked: 1},
		{name: "a baseline of another hash takes the recovery publish", hash: func(policydoc.Parsed) string { return "sha256:" + strings.Repeat("ee", 32) },
			wantAsked: 2, wantErr: errAppRecoverNotBuilt},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, r := newPhaseWorld(t), newRecovery(t)
			head := w.head("app")
			s := keys.State{Tenant: r.account.Tenant, CoordinatorURL: r.account.URL, CoordinatorPin: r.account.Pin, ReadKey: w.appRead}
			if err := keys.Save(r.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			dev := &baselineDevice{held: signer.Held{Recovery: true, Version: 5, Hash: tc.hash(head)}, after: signer.Held{Version: 5, Hash: head.Hash()}}
			front := &deviceFront{dev: dev}
			p := Publisher{Admin: r.admin}
			run := appRecoverRun{paths: r.paths, acct: keys.Account{Tenant: r.account.Tenant, URL: r.account.URL, Pin: r.account.Pin},
				own: keys.AppRecoveryKeys{Admin: keys.Key{Label: "app", Pub: w.app}}, backup: w.recovery.PublicKey(), tokens: r.backupTokens(t)}
			err := p.recoverEngine(t.Context(), run, front, appChoice{head: head, v: w.verifier})
			if !wrapsOnly(err, tc.wantErr) || dev.froms != tc.wantFroms || front.asked != tc.wantAsked {
				t.Errorf("the engine = %v after %d follows from the baseline and %d asks for the signer, want %v after %d and %d",
					err, dev.froms, front.asked, tc.wantErr, tc.wantFroms, tc.wantAsked)
			}
		})
	}
}

type baselineDevice struct {
	unbuiltDevice
	held, after signer.Held
	froms       int
}

func (d *baselineDevice) follow(context.Context) (signer.Held, bool, error) {
	if d.froms > 0 {
		return d.after, true, nil
	}
	return d.held, true, nil
}

func (d *baselineDevice) followFrom(context.Context, signer.Chain, signer.Held) error {
	d.froms++
	return nil
}

type deviceFront struct {
	routeFront
	dev deviceSigner
}

func (f *deviceFront) device() deviceSigner {
	f.asked++
	return f.dev
}

func TestAGrantsUploadThatFailsAfterTheRecoveryPublishLandedStopsBeforeTheClose(t *testing.T) {
	t.Parallel()
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	a, _ := publishRecovery(t, withAServer(t, narrowing, sync))
	co := a.old.co
	co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	down := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		return nil, errors.New("the grants upload is down")
	}
	co.answerGrants.Store(&down)
	err := a.run(t)
	s := a.state(t)
	held := s.Recovery != nil && s.Recovery.Publish != nil && len(s.Recovery.Publish.Grants) == 1
	if held {
		_, err := keys.RecoveryEntry(a.paths.Owner, s.Recovery.Publish.Grants[0].Hash, keys.GrantsEntry)
		held = err == nil
	}
	if err == nil || !strings.Contains(err.Error(), "access rules of web1") || !held {
		t.Errorf("the run = %v with the record %+v, want the stop at web1's failed upload before the close, with the recovery publish and its access rules held", err, s.Recovery)
	}
}

func TestARefusedCutIsMarkedByTheKeyThatItCuts(t *testing.T) {
	t.Parallel()
	admin, breakGlass, agent := keyLineOf(t), keyLineOf(t), keyLineOf(t)
	base := policydoc.Doc{AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: admin, Label: "phone"}), BreakGlass: policydoc.NewList(breakGlass)}
	fingerprint := func(line string) string {
		fp, err := entryFingerprint(line)
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	tests := []struct {
		name string
		cuts string
		want keys.RefusedCut
	}{
		{name: "an admin key", cuts: admin, want: keys.RefusedCut{Field: keys.CutFieldAdmin, Label: "phone", Fingerprint: fingerprint(admin)}},
		{name: "a break-glass key", cuts: breakGlass, want: keys.RefusedCut{Field: keys.CutFieldBreakGlass, Fingerprint: fingerprint(breakGlass)}},
		{name: "an agent of the removal", cuts: agent, want: keys.RefusedCut{Field: keys.CutFieldAgents}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, object, err := bundle.NewRevocationDraft(bundle.KindRevokeOwner, ownerRevocation(tenant, []string{tc.cuts}, time.Unix(1_900_000_000, 0)))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := refusedCutOf(base, object); err != nil || got != tc.want {
				t.Errorf("refusedCutOf = %+v, %v, want %+v", got, err, tc.want)
			}
		})
	}
}
