package publish

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (w *world) heldCounts(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, server := range []string{"web1", "web2"} {
		c, _, err := held.Load(w.paths.Owner, tenant, server)
		if err != nil {
			t.Fatal(err)
		}
		out[server] = len(c.Grants)
	}
	return out
}

var approval = []string{"sign-host-certs", "sign-publish"}

func (w *world) anotherDevicePublishes(t *testing.T) {
	t.Helper()
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires += 2 })
}

func TestAPairThatCanNeverLandIsRemovedAndNothingMoreIsSigned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		fail func(w *world)
	}{
		{"the coordinator refuses the upload", func(w *world) { w.co.refuse.Store(true) }},
		{"the upload call fails", func(w *world) { w.co.downPublish.Store(true) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.stageKey(t, "tablet")
			before, signed, uploads := w.heldCounts(t), len(w.asked(t)), len(w.co.grants)
			app := w.publisher()
			app.afterClassifyOverride = func() {
				tc.fail(w)
				w.anotherDevicePublishes(t)
			}
			res, err := app.PublishApp(t.Context(), "")
			if want := []keys.StagedChange{w.keyAdd(t, "tablet")}; err != nil || res.Waiting != WaitHeadMoved || res.Policy != nil || !slices.Equal(res.Changes, want) {
				t.Errorf("publishApp = %+v, %v, want %s with no policy and %v staged now", res, err, WaitHeadMoved, want)
			}
			if w.pending(t) || !maps.Equal(w.heldCounts(t), before) {
				t.Errorf("the run left the pair: %v, and the documents held %v, want none and %v", w.pending(t), w.heldCounts(t), before)
			}
			if got := w.signedSince(t, signed); !slices.Equal(got, approval) || len(w.co.grants) != uploads || w.state(t).Head.Version != 3 {
				t.Errorf("the helper signed %v, the coordinator took %d grants documents and the head is version %d, want the approval of the refused publish alone %v, no grants document and version 3", got, len(w.co.grants)-uploads, w.state(t).Head.Version, approval)
			}
		})
	}
}

func TestAnUploadThatCameToNothingOnAHeadThatDidNotMoveKeepsThePair(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		fail func(w *world, app *Publisher)
		want string
	}{
		{"the call fails and the head is the one that the pair follows", func(w *world, _ *Publisher) { w.co.downPublish.Store(true) }, "could not be sent"},
		{"the call fails and the second follow fails too", func(w *world, app *Publisher) {
			w.co.policyLimited.Store(1)
			app.sleepOverride = func(context.Context, time.Duration) error { w.co.down.Store(true); return nil }
		}, "could not be followed again"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			w.stageKey(t, "tablet")
			before := w.heldCounts(t)
			app := w.publisher()
			tc.fail(w, &app)
			res, err := app.PublishApp(t.Context(), "")
			if err == nil || !strings.Contains(err.Error(), tc.want) || res.Waiting != "" {
				t.Errorf("publishApp = %+v, %v, want an error that says %q", res, err, tc.want)
			}
			if !w.pending(t) || maps.Equal(w.heldCounts(t), before) {
				t.Errorf("the pair is kept: %v, and the documents held are %v, want the pair kept and more documents than the %v held before", w.pending(t), w.heldCounts(t), before)
			}
		})
	}
}

func TestALostAnswerIsRecordedWhenTheSecondFollowFindsThePair(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.stageKey(t, "tablet")
	lost := func() error { return errors.New("the answer is lost") }
	w.co.afterStore.Store(&lost)
	res, err := w.publishApp(t, w.changeIDOf(t, "tablet"))
	if err != nil || res.Waiting != "" || res.Policy == nil || res.Policy.Version != 2 || w.state(t).Head.Version != 2 || w.pending(t) {
		t.Errorf("publishApp = %+v, %v, the head is %+v and a pair is kept: %v, want version 2 recorded and no pair", res, err, w.state(t).Head, w.pending(t))
	}
}

func TestAKeptPairOnAHeadThatMovedIsRemovedBeforeAnyApproval(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		world func(t *testing.T) *world
	}{
		{"a pair that this device signed", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.stageKey(t, "tablet")
			w.co.downPublish.Store(true)
			if _, err := w.publishApp(t, ""); err == nil || !w.pending(t) {
				t.Fatalf("the run against a coordinator that takes no policy = %v and keeps a pair: %v, want an error and a kept pair", err, w.pending(t))
			}
			w.co.downPublish.Store(false)
			w.anotherDevicePublishes(t)
			return w
		}},
		{"a pair that the phone signed", func(t *testing.T) *world {
			w := publishedWorld(t)
			foreign := w.foreignChange(t, func(*policydoc.Doc) {}, w.phone)
			if err := w.publisher().ImportChange(t.Context(), exported(t, foreign)); err != nil {
				t.Fatal(err)
			}
			w.anotherDevicePublishes(t)
			return w
		}},
		{"a pair that waits for a co-signer", func(t *testing.T) *world {
			w := thresholdTwoWorld(t)
			w.keepAWaitingChange(t)
			w.nextPolicy(t, func(d *policydoc.Doc) { d.Expires += 2 }, true)
			return w
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			signed := len(w.asked(t))
			res, err := w.publishApp(t, "")
			if err != nil || res.Waiting != WaitHeadMoved || res.Policy != nil {
				t.Errorf("publishApp = %+v, %v, want %s with no policy", res, err, WaitHeadMoved)
			}
			if got := w.signedSince(t, signed); w.pending(t) || len(got) != 0 {
				t.Errorf("a pair is kept: %v, and the helper was asked %v, want the pair removed and no approval", w.pending(t), got)
			}
		})
	}
}

func TestARefusedLaterPairIsDroppedOnlyWhenTheRefusalIsFinalAndTheSignerKeepsNoBaseline(t *testing.T) {
	t.Parallel()
	forms := []struct {
		name string
		run  func(t *testing.T, w *world) error
	}{
		{"tilism publish", func(t *testing.T, w *world) error { return w.publish(t) }},
		{"publish --json", func(t *testing.T, w *world) error { _, err := w.publishApp(t, ""); return err }},
	}
	tests := []struct {
		name     string
		keyFile  bool
		baseline bool
		fault    string
		refusal  ownerv1.Refusal
		kept     bool
		docsKept bool
		refused  changes.Refusal
		wantErr  string
	}{
		{name: "a final refusal and a signer that keeps no baseline", keyFile: true, wantErr: "The signed pair is dropped"},
		{name: "a final refusal and a signer that keeps a baseline", baseline: true, kept: true, refused: changes.RefusedFinal, wantErr: "won't sign version 2 a second time"},
		{name: "a final refusal and a helper that answers unknown command to follow", baseline: true, fault: signertest.FaultNoFollow, kept: true, refused: changes.RefusedFinal, wantErr: "won't sign version 2 a second time"},
		{name: "a refusal that is not final", refusal: ownerv1.Refusal_REFUSAL_UNKNOWN_FIELD, kept: true, docsKept: true, refused: changes.RefusedRetrying, wantErr: "tilism change cancel"},
	}
	for _, tc := range tests {
		for _, form := range forms {
			if tc.keyFile && form.name != "tilism publish" {
				continue
			}
			t.Run(tc.name+", "+form.name, func(t *testing.T) {
				t.Parallel()
				w, _ := serverWorld(t, tc.fault)
				if tc.keyFile {
					signWithKeyFile(t, w)
				}
				var state string
				if tc.baseline {
					signertest.NeedVerifier(t)
					state = t.TempDir()
					w.helper.set(t, signertest.StateEnv, state)
					if err := signertest.HoldBaseline(state, w.co.head.GetObject()); err != nil {
						t.Fatal(err)
					}
				}
				before, signed := w.heldCounts(t), len(w.asked(t))
				w.co.refusal.Store(int32(tc.refusal))
				w.co.refuse.Store(true)
				if err := form.run(t, w); err == nil || !strings.Contains(err.Error(), "refused the version 2") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("the run that the coordinator refuses = %v, want the refusal and %q", err, tc.wantErr)
				}
				if kept := !maps.Equal(w.heldCounts(t), before); w.pending(t) != tc.kept || kept != tc.docsKept {
					t.Errorf("the pair is kept: %v, and the documents held are %v (%v before), want the pair kept: %v, and documents kept for it: %v", w.pending(t), w.heldCounts(t), before, tc.kept, tc.docsKept)
				}
				if tc.kept {
					if got, err := changes.Read(t.Context(), filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); err != nil || got.Refused != tc.refused {
						t.Errorf("the kept pair says that its refusal ended as %q (%v), want %q", got.Refused, err, tc.refused)
					}
				}
				if v, _, err := signertest.Baseline(state); tc.baseline && (err != nil || v != 2) {
					t.Errorf("the helper holds version %d (%v), want the version 2 that it signed, so that it can't sign it again", v, err)
				}
				w.co.refuse.Store(false)
				w.admin.In = strings.NewReader("y\n")
				if err := form.run(t, w); err != nil && (!tc.kept || tc.docsKept) {
					t.Fatalf("the rerun: %v", err)
				}
				want := slices.Concat(approval, approval)
				switch {
				case tc.keyFile:
					want = nil
				case tc.kept:
					want = approval
				}
				if got := w.signedSince(t, signed); !slices.Equal(got, want) || w.state(t).Head.Version != 2 {
					t.Errorf("the helper signed %v and the head is version %d, want %v and version 2", got, w.state(t).Head.Version, want)
				}
			})
		}
	}
}

func TestAPairThatAnotherKeySignedIsNeverDroppedForASignerThatKeepsNoBaseline(t *testing.T) {
	t.Parallel()
	own, _ := ed25519Signer(t)
	other, _ := ed25519Signer(t)
	object := []byte("a policy")
	signed := func(signers ...ssh.Signer) *ownerv1.PublishPolicyRequest {
		entry := &commonv1.Entry{Object: object}
		for _, s := range signers {
			sig, err := sshsig.Sign(s, policydoc.Namespace, object)
			if err != nil {
				t.Fatal(err)
			}
			entry.Sigs = append(entry.Sigs, sig)
		}
		return &ownerv1.PublishPolicyRequest{Policy: entry}
	}
	tests := []struct {
		name string
		pair *ownerv1.PublishPolicyRequest
		want bool
	}{
		{"only this device signed", signed(own), true},
		{"another key co-signed", signed(own, other), false},
		{"another key signed alone", signed(other), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pub := publication{pair: tc.pair, own: own.PublicKey(), keepsBaseline: func() bool { return false }}
			if got := pub.signsAgain(); got != tc.want {
				t.Errorf("signsAgain = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAPairThatTheHeadMovedFromListsWhatTheNewHeadStillLacks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		moved func(t *testing.T, w *world)
		want  func(t *testing.T, w *world) []keys.StagedChange
		said  string
	}{
		{"the phone publishes the key that is staged", func(t *testing.T, w *world) {
			var tablet string
			for _, k := range w.state(t).Keys {
				if k.Label == "tablet" {
					tablet = k.Pub
				}
			}
			w.phonePublishes(t, func(d *policydoc.Doc) {
				d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: tablet, Label: "tablet", Kind: "software"})...)
			})
		}, func(*testing.T, *world) []keys.StagedChange { return []keys.StagedChange{policyEdit} }, ""},
		{"policy.yaml no longer compiles over the new head", func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: [\n")
			w.anotherDevicePublishes(t)
		}, func(t *testing.T, w *world) []keys.StagedChange {
			return []keys.StagedChange{w.keyAdd(t, "tablet"), policyEdit}
		},
			"policy.yaml could not be compiled over the new head"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			w.stageKey(t, "tablet")
			w.writePolicy(t, changedFile)
			app := w.publisher()
			app.afterClassifyOverride = func() {
				w.co.downPublish.Store(true)
				tc.moved(t, w)
			}
			res, err := app.PublishApp(t.Context(), "")
			if want := tc.want(t, w); err != nil || res.Waiting != WaitHeadMoved || res.Policy != nil || !slices.Equal(res.Changes, want) {
				t.Errorf("publishApp = %+v, %v, want %s with no policy and %v listed", res, err, WaitHeadMoved, want)
			}
			if said := strings.Contains(w.out.String(), tc.said); !said {
				t.Errorf("the run said %q, want a line that says %q", w.out.String(), tc.said)
			}
		})
	}
}

func TestAKeptPairIsSentAndWhatPolicyYamlGainedSinceIsListed(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.stageKey(t, "tablet")
	w.co.downPublish.Store(true)
	if _, err := w.publishApp(t, ""); err == nil || !w.pending(t) {
		t.Fatalf("the run against a coordinator that takes no policy = %v and keeps a pair: %v, want an error and a kept pair", err, w.pending(t))
	}
	w.co.downPublish.Store(false)
	w.writePolicy(t, changedFile)
	signed := len(w.asked(t))
	res, err := w.publishApp(t, "")
	if want := []keys.StagedChange{policyEdit}; err != nil || res.Waiting != WaitOtherChanges || res.Policy == nil || res.Policy.Version != 2 || !slices.Equal(res.Changes, want) {
		t.Errorf("publishApp = %+v, %v, want version 2 published and %v left", res, err, want)
	}
	if got := w.signedSince(t, signed); len(got) != 0 || w.pending(t) {
		t.Errorf("the helper was asked %v and a pair is kept: %v, want no approval and no pair", got, w.pending(t))
	}
}
