package publish

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestEveryStopOfTheRemovalHasItsID(t *testing.T) {
	t.Parallel()
	cause := errors.New("the cause")
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"a held removal of another label", fmt.Errorf("%w. The held removal is of \"mac\"", errRemovalHeld), stopRemovalHeld},
		{"an earlier pair that no publish can send", fmt.Errorf("%w: another admin key signed it", ErrRemovalKeptChange), stopKeptChange},
		{"an earlier pair whose send got no verdict", fmt.Errorf("%w: %w", ErrRemovalService, cause), stopService},
		{"the removal's own send with no verdict", fmt.Errorf("%w: %w", errRemovalNoVerdict, cause), stopService},
		{"a head whose admin_threshold is above 1", thresholdStop{errRemovalThreshold, 2}, stopThreshold},
		{"a head that lacks this device's admin key", errRemovalNewKey, stopNewKey},
		{"a label that is no candidate", staleChoice{errRemovalNotCandidate, policydoc.Doc{}, nil, ""}, stopChoiceStale},
		{"a definite refusal of the removal's pair", fmt.Errorf("%w: %w", errRemovalRefused, cause), stopRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			end, err := withStopFacts(RemovalEnd{}, tc.err)
			if got := RemovalStopID(err); got != tc.want {
				t.Errorf("the stop is %q, want %q", got, tc.want)
			}
			if (end.Threshold != nil) != (tc.want == stopThreshold) || (end.Threshold != nil && *end.Threshold != 2) {
				t.Errorf("the threshold beside the stop is %v, want 2 at the threshold stop alone", end.Threshold)
			}
		})
	}
}

func withoutPhone(d *policydoc.Doc) {
	d.AdminKeys = policydoc.NewList(slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Label == "phone" })...)
	d.ReadKeys = policydoc.NewList(slices.DeleteFunc(readKeysSlice(*d), func(r policydoc.ReadKey) bool { return r.Device == "phone" })...)
}

func TestRemovalPhaseOfReadsTheFirstPhaseThatHolds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		noYes    bool
		after    func(t *testing.T, w *keyWorld)
		headLife time.Duration
		label    string
		want     RemovalPhase
		wantErr  error
		fails    bool
	}{
		{name: "a yes whose pair waits on the head that the drops were built on is signed", want: RemovalSigned},
		{name: "a yes whose policy the head is, is landed", want: RemovalLanded, after: func(t *testing.T, w *keyWorld) {
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a recorded policy that the chain holds below a later head is landed", want: RemovalLanded, after: func(t *testing.T, w *keyWorld) {
			if err := w.publish(t); err != nil {
				t.Fatal(err)
			}
			w.nextPolicy(t, func(d *policydoc.Doc) { d.Expires++ }, true)
		}},
		{name: "a head that another device published without the lost key, which is not the recorded policy, is let go",
			want: RemovalLetGo, after: func(t *testing.T, w *keyWorld) { w.phonePublishes(t, withoutPhone) }},
		{name: "signed drops whose policy expired on this device's clock on the head that they were built on are let go",
			want: RemovalLetGo, headLife: 10 * DefaultLife, after: func(_ *testing.T, w *keyWorld) {
				w.admin.Now = func() time.Time { return w.now.Add(2 * DefaultLife) }
				w.co.now = w.admin.Now
			}},
		{name: "drops that wait for a yes are the chosen phase", noYes: true, want: RemovalChosen},
		{name: "a record beside drops that no one signed is no phase", noYes: true, fails: true, after: func(t *testing.T, w *keyWorld) {
			w.setState(t, func(s *keys.State) {
				s.Removal = &keys.RemovalRecord{Label: "phone", Lost: fingerprintOfLine(t, w.phoneLine)}
			})
		}},
		{name: "a run with another label than the held record's is the removal-held stop", label: "laptop", wantErr: errRemovalHeld},
		{name: "a kept pair of another change that the service refused for good is the kept-change stop", noYes: true, wantErr: ErrRemovalKeptChange,
			after: func(t *testing.T, w *keyWorld) {
				w.waitingPair(t)
				kept := w.keptChange(t)
				kept.Refused = changes.RefusedFinal
				if err := writeChange(t.Context(), w.storeFile(), kept); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a kept console move that the head's recovery key signed is this device's, so the drops stay chosen", noYes: true, want: RemovalChosen,
			after: func(t *testing.T, w *keyWorld) {
				w.co.downPublish.Store(true)
				if _, err := w.moveConsole(t, movedConsole, "y"); err == nil || !w.pendingExists(t) {
					t.Fatalf("the move to a coordinator that is down = %v with a pair kept: %v, want an error and the pair", err, w.pendingExists(t))
				}
				w.co.downPublish.Store(false)
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var edit []func(*policydoc.Doc)
			if tc.headLife != 0 {
				edit = append(edit, func(d *policydoc.Doc) { d.Expires = time.Now().Add(tc.headLife).Unix() })
			}
			w := newKeyWorld(t, false, edit...)
			built := w.build(t, w.publisher())
			if !tc.noYes {
				if err := w.confirm(t, built); err != nil {
					t.Fatalf("Confirm = %v", err)
				}
			}
			if tc.after != nil {
				tc.after(t, w)
			}
			var got RemovalView
			err := w.removal(t, func(m *Removal) (err error) {
				got, err = m.Phase(t.Context(), tc.label)
				return err
			})
			switch {
			case tc.fails:
				if err == nil {
					t.Errorf("Phase = %+v, want an error and no phase", got)
				}
			case !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && got.Phase != tc.want):
				t.Errorf("Phase = %+v, %v, want the phase %d and the stop %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

type stepped struct {
	built RemovalDrops
	pair  []byte
	end   RemovalEnd
	err   error
}

func TestARemovalGoesOnFromItsPhase(t *testing.T) {
	t.Parallel()
	unavailable := connect.NewError(connect.CodeUnavailable, "down")
	downHostKey := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) { return nil, unavailable }
	rejoined := keyLineOf(t)
	tests := []struct {
		name           string
		noBuild, noYes bool
		before         func(t *testing.T, w *keyWorld)
		step           func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error)
		check          func(t *testing.T, w *keyWorld, r stepped)
	}{
		{
			name: "the signed phase sends the pair, posts the agents pair once it lands and ends the removal in 1 write",
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if r.err != nil {
					t.Fatalf("Resend = %v", r.err)
				}
				s := w.state(t)
				if s.Head.Hash != r.built.Policy || s.Removal != nil || s.ChoiceRecorded() || (s.Recovery != nil && s.Recovery.Drops != nil) || len(s.RecoveryKept) != 0 {
					t.Errorf("the state holds the head %s, the removal %+v, the choice %q and the record %+v with kept IDs %+v, want the drops' head and nothing of the removal",
						s.Head.Hash, s.Removal, s.RecoveryLostDevices, s.Recovery, s.RecoveryKept)
				}
				if !slices.ContainsFunc(s.Dismissed, func(d keys.Dismissal) bool { return d.ID == keys.RestoreDevices && d.Name == "phone" }) {
					t.Errorf("the state dismisses %+v, want the devices item of phone", s.Dismissed)
				}
				if !w.posted(r.pair) || r.end.Restore == nil || !slices.Contains(r.end.PostedTo, botServer) {
					t.Errorf("the end is %+v and the agents pair was posted: %v, want it posted, %s in posted_to and a restore list", r.end, w.posted(r.pair), botServer)
				}
				if kept := s.HostKeyDocs[botServer]; kept == nil || !kept.Uploaded {
					t.Errorf("the state keeps %+v for %s, want the uploaded copy", kept, botServer)
				}
			},
		},
		{
			name:   "a host key upload with no verdict stops at service, and the rerun finishes the removal with no new approval",
			before: func(_ *testing.T, w *keyWorld) { w.co.answerHostKey.Store(&downHostKey) },
			step:   resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if !errors.Is(r.err, errRemovalNoVerdict) || w.state(t).Removal == nil {
					t.Fatalf("Resend = %v with the removal %+v, want the service stop with the record kept", r.err, w.state(t).Removal)
				}
				w.co.answerHostKey.Store(nil)
				asked := w.signPublishes(t)
				if err := w.rerunLands(t); err != nil || w.signPublishes(t) != asked || w.state(t).Removal != nil {
					t.Errorf("the rerun = %v after %d new approvals with the removal %+v, want it finished with none", err, w.signPublishes(t)-asked, w.state(t).Removal)
				}
			},
		},
		{
			name: "a send with no verdict stops at service with the record and the pair kept",
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				w.co.downPublish.Store(true)
				return m.Resend(t.Context())
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if !errors.Is(r.err, errRemovalNoVerdict) || w.state(t).Removal == nil || !w.pending(t) {
					t.Errorf("Resend = %v with the removal %+v and a pending pair: %v, want the service stop with both kept", r.err, w.state(t).Removal, w.pending(t))
				}
			},
		},
		{
			name: "a pair that the follow adopts as the head after its send is landed, and the agents pair is posted",
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				w.storesPair(t)
				return m.Resend(t.Context())
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || s.Removal != nil || s.Head.Hash != r.built.Policy || !w.posted(r.pair) {
					t.Errorf("Resend = %v with the removal %+v at the head %s, and the agents pair was posted: %v, want the removal finished on the drops' head with it posted",
						r.err, s.Removal, s.Head.Hash, w.posted(r.pair))
				}
			},
		},
		{
			name: "a landing whose grants documents get no verdict posts no agents pair and stops at service",
			before: func(_ *testing.T, w *keyWorld) {
				fail := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) { return nil, unavailable }
				w.co.answerGrants.Store(&fail)
			},
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if !errors.Is(r.err, errRemovalNoVerdict) || w.posted(r.pair) || w.state(t).Removal == nil {
					t.Errorf("Resend = %v, the agents pair was posted: %v, and the removal is %+v, want the service stop with no agents pair and the record kept", r.err, w.posted(r.pair), w.state(t).Removal)
				}
			},
		},
		{
			name: "a landing whose recorded grants document no longer reads stops at other, which the rerun meets again",
			before: func(t *testing.T, w *keyWorld) {
				g := w.state(t).Recovery.Drops.Grants[0]
				file := filepath.Join(w.paths.Owner, localstate.RecoveryDir, strings.TrimPrefix(g.Hash, "sha256:")+".json")
				if err := os.WriteFile(file, []byte(`{"object":"bm90IGl0"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if id := RemovalStopID(r.err); r.err == nil || id != stopOther || w.state(t).Removal == nil {
					t.Errorf("Resend = %v, the stop %q, with the removal %+v, want the other stop with the record kept", r.err, id, w.state(t).Removal)
				}
			},
		},
		{
			name:   "an agents pair that the coordinator refuses is let go with 1 line, and the removal finishes",
			before: func(t *testing.T, w *keyWorld) { w.refusesAgentsPair(t) },
			step:   resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if r.err != nil || w.state(t).Removal != nil || !containsSub(w.told(), "removed keys of 1 agent (bot)") {
					t.Errorf("Resend = %v with the removal %+v, and the owner was told %q, want the removal finished and 1 line that names bot", r.err, w.state(t).Removal, w.told())
				}
			},
		},
		{
			name:   "a host key copy that the coordinator refuses for another reason is let go with 1 line and named in revouch_refused, and the removal finishes",
			before: func(_ *testing.T, w *keyWorld) { w.refusesKeyDocs(ownerv1.Refusal_REFUSAL_SCOPE) },
			step:   resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || s.Removal != nil || !slices.Equal(r.end.RevouchRefused, []string{botServer}) || slices.Contains(s.NotNewer, botServer) || !containsSub(w.told(), "without re-vouching "+botServer) {
					t.Errorf("Resend = %v with the removal %+v, revouch_refused %q and NotNewer %q, and the owner was told %q, want the removal finished with %s in revouch_refused alone and 1 line that names it",
						r.err, s.Removal, r.end.RevouchRefused, s.NotNewer, w.told(), botServer)
				}
			},
		},
		{
			name: "a host key copy that this device refuses as not newer before the send is let go with 1 line and named in revouch_refused, and the removal finishes",
			before: func(t *testing.T, w *keyWorld) {
				w.setState(t, func(s *keys.State) { s.HostKeyDocs[botServer].Floor = uint64(w.now.Add(24 * time.Hour).Unix()) }) //nolint:gosec // G115: the clock is after 1970
			},
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				w.co.mu.Lock()
				puts := len(w.co.hostKeyPuts)
				w.co.mu.Unlock()
				if s := w.state(t); r.err != nil || s.Removal != nil || !slices.Equal(r.end.RevouchRefused, []string{botServer}) || slices.Contains(s.NotNewer, botServer) || puts != 0 || !containsSub(w.told(), "without re-vouching "+botServer) {
					t.Errorf("Resend = %v with the removal %+v, revouch_refused %q, NotNewer %q and %d uploads, and the owner was told %q, want the removal finished, nothing sent, %s in revouch_refused alone and 1 line that names it",
						r.err, s.Removal, r.end.RevouchRefused, s.NotNewer, puts, w.told(), botServer)
				}
			},
		},
		{
			name: "a restore that can't be read after the ending write is said in 1 line and is empty, and the removal finishes",
			before: func(t *testing.T, w *keyWorld) {
				gone := func() {
					if err := os.Remove(filepath.Join(w.paths.Owner, localstate.FollowerFile)); err != nil {
						t.Error(err)
					}
				}
				w.co.afterHostKey.Store(&gone)
			},
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				told := w.told()
				if s := w.state(t); r.err != nil || s.Removal != nil || r.end.Restore == nil || len(r.end.Restore) != 0 || len(told) != 1 || !containsSub(told, "tilism status --json reads it again") {
					t.Errorf("Resend = %v with the removal %+v and restore %+v, and the owner was told %q, want the removal finished, restore [] and 1 line that says so",
						r.err, s.Removal, r.end.Restore, told)
				}
			},
		},
		{
			name:   "a host key copy that the coordinator refuses as not newer is named in revouch_refused and recorded",
			before: func(_ *testing.T, w *keyWorld) { w.refusesKeyDocs(ownerv1.Refusal_REFUSAL_NOT_NEWER) },
			step:   resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if len(facts(t, r.built).Revouched) != 1 {
					t.Fatalf("the drops re-vouch %+v, want %s", facts(t, r.built).Revouched, botServer)
				}
				if s := w.state(t); r.err != nil || !slices.Equal(r.end.RevouchRefused, []string{botServer}) || !slices.Contains(s.NotNewer, botServer) {
					t.Errorf("Resend = %v with revouch_refused %q and NotNewer %q, want %s in both", r.err, r.end.RevouchRefused, s.NotNewer, botServer)
				}
			},
		},
		{
			name: "a send that meets a moved head that still holds the lost key ends at head-moved with the removal cleared",
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires += 2 })
				return m.Resend(t.Context())
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != WaitHeadMoved || s.Removal != nil || s.ChoiceRecorded() || w.pending(t) {
					t.Errorf("Resend = %+v, %v with the removal %+v, the choice %q and a pending pair: %v, want head-moved with nothing of the removal left", r.end, r.err, s.Removal, s.RecoveryLostDevices, w.pending(t))
				}
			},
		},
		{
			name: "a send that meets a moved head without the lost key lets the record go in the same run, which keeps the choice",
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				w.phonePublishes(t, withoutPhone)
				return m.Resend(t.Context())
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != waitRemovalDrops || s.Removal != nil || !slices.Equal(s.RecoveryLostDevices, []string{"phone"}) {
					t.Errorf("Resend = %+v, %v with the removal %+v and the choice %q, want new drops of phone at the drops wait", r.end, r.err, s.Removal, s.RecoveryLostDevices)
				}
			},
		},
		{
			name: "an earlier pair whose send moves the head lets the record go, which keeps the choice",
			before: func(t *testing.T, w *keyWorld) {
				removalPair := w.keptChange(t)
				var rec *keys.RemovalRecord
				w.setState(t, func(s *keys.State) { rec, s.Removal = s.Removal, nil })
				if err := os.Remove(w.storeFile()); err != nil {
					t.Fatal(err)
				}
				w.waitingPair(t)
				w.setState(t, func(s *keys.State) { s.Removal = rec })
				if w.keptChange(t).Hash() == removalPair.Hash() {
					t.Fatal("the pending file holds the removal's pair, want the earlier change's")
				}
			},
			step: resend,
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != waitRemovalDrops || s.Removal != nil || !slices.Equal(s.RecoveryLostDevices, []string{"phone"}) {
					t.Errorf("Resend = %+v, %v with the removal %+v and the choice %q, want new drops of phone at the drops wait", r.end, r.err, s.Removal, s.RecoveryLostDevices)
				}
			},
		},
		{
			name:   "a let-go whose write of the record fails is the let-go phase again, which keeps the choice",
			before: func(t *testing.T, w *keyWorld) { w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ }) },
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				if err := w.breakSaves(); err != nil {
					t.Fatal(err)
				}
				err := m.LetGo(t.Context())
				if merr := w.mendSaves(); merr != nil {
					t.Fatal(merr)
				}
				return RemovalEnd{}, err
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if r.err == nil {
					t.Fatal("LetGo saved the state into a directory")
				}
				var end RemovalEnd
				err := w.removal(t, func(m *Removal) error {
					v, err := m.Phase(t.Context(), "")
					if err != nil || v.Phase != RemovalLetGo {
						return fmt.Errorf("the rerun's phase is %d (%w), want the let-go phase", v.Phase, err)
					}
					if err := m.LetGo(t.Context()); err != nil {
						return err
					}
					end, err = m.Choose(t.Context(), RemovalRun{})
					return err
				})
				if s := w.state(t); err != nil || end.Waiting != waitRemovalDrops || !slices.Equal(s.RecoveryLostDevices, []string{"phone"}) {
					t.Errorf("the rerun = %+v, %v with the choice %q, want new drops of phone at the drops wait", end, err, s.RecoveryLostDevices)
				}
			},
		},
		{
			name: "a definite refusal of the pair ends at refused with the record and the choice cleared",
			step: func(t *testing.T, w *keyWorld, m *Removal) (RemovalEnd, error) {
				w.co.refuse.Store(true)
				return m.Resend(t.Context())
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); !errors.Is(r.err, errRemovalRefused) || s.Removal != nil || s.ChoiceRecorded() {
					t.Errorf("Resend = %v with the removal %+v and the choice %q, want the refused stop with both cleared", r.err, s.Removal, s.RecoveryLostDevices)
				}
			},
		},
		{
			name:   "the let-go phase keeps the choice, so its build is for the same label",
			before: func(t *testing.T, w *keyWorld) { w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ }) },
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				if err := m.LetGo(t.Context()); err != nil {
					return RemovalEnd{}, err
				}
				return m.Choose(t.Context(), RemovalRun{})
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != waitRemovalDrops || s.Removal != nil || !slices.Equal(s.RecoveryLostDevices, []string{"phone"}) || bytes.Contains(r.end.Drops, []byte(r.built.Policy)) {
					t.Errorf("Choose = %+v, %v with the choice %q, want new drops of phone at the drops wait", r.end, r.err, s.RecoveryLostDevices)
				}
			},
		},
		{
			name:   "a yes on a head that moved since the build builds the drops again on it and waits for a new yes",
			noYes:  true,
			before: func(t *testing.T, w *keyWorld) { w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ }) },
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				return m.Choose(t.Context(), RemovalRun{Label: "phone", ConfirmDrops: m.r.s.Recovery.Drops.Hash})
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if r.err != nil || r.end.Waiting != waitRemovalDrops || bytes.Contains(r.end.Drops, []byte(r.built.Policy)) || w.state(t).Removal != nil {
					t.Errorf("Choose = %+v, %v, want new drops at the drops wait and no record", r.end, r.err)
				}
			},
		},
		{
			name:   "a run with the choice's label on a head that gives the label another admin key removes that device by its own key",
			noYes:  true,
			before: func(t *testing.T, w *keyWorld) { w.rejoins(t, rejoined) },
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				return m.Choose(t.Context(), RemovalRun{Label: "phone"})
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != waitRemovalDrops || len(s.RecoveryLost) != 1 || !names.SameKey(s.RecoveryLost[0], rejoined) {
					t.Errorf("Choose = %+v, %v with the lost keys %q, want drops whose lost key is the rejoined one", r.end, r.err, s.RecoveryLost)
				}
			},
		},
		{
			name:   "a run with no label on a head that gives the choice's label another admin key goes on with the choice's lost key",
			noYes:  true,
			before: func(t *testing.T, w *keyWorld) { w.rejoins(t, rejoined) },
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				return m.Choose(t.Context(), RemovalRun{})
			},
			check: func(t *testing.T, w *keyWorld, r stepped) {
				if s := w.state(t); r.err != nil || r.end.Waiting != waitRemovalDrops || len(s.RecoveryLost) != 1 || !names.SameKey(s.RecoveryLost[0], w.phoneLine) {
					t.Errorf("Choose = %+v, %v with the lost keys %q, want drops whose lost key is the choice's", r.end, r.err, s.RecoveryLost)
				}
			},
		},
		{
			name:    "a run with no label and no choice waits for the lost device over the head's candidates",
			noBuild: true,
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				return m.Choose(t.Context(), RemovalRun{})
			},
			check: func(t *testing.T, _ *keyWorld, r stepped) {
				var candidates []recoverAppCandidate
				if r.err != nil || r.end.Waiting != waitRemovalLostDevice || json.Unmarshal(r.end.Candidates, &candidates) != nil || len(candidates) != 1 || candidates[0].Label != "phone" {
					t.Errorf("Choose = %+v, %v, want the lost-device wait with the phone alone", r.end, r.err)
				}
			},
		},
		{
			name:    "a label that is no candidate is the choice-stale stop with the head's candidates",
			noBuild: true,
			step: func(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) {
				return m.Choose(t.Context(), RemovalRun{Label: "nobody"})
			},
			check: func(t *testing.T, _ *keyWorld, r stepped) {
				if RemovalStopID(r.err) != stopChoiceStale || !bytes.Contains(r.end.Candidates, []byte(`"phone"`)) {
					t.Errorf("Choose = %+v, %v, want the choice-stale stop with the phone among the candidates", r.end, r.err)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t, false)
			w.servesBases(t)
			w.phoneRecord(t)
			w.keepsPhoneKeyDoc(t, false)
			var r stepped
			if !tc.noBuild {
				r.built = w.build(t, w.publisher())
			}
			if !tc.noBuild && !tc.noYes {
				if err := w.confirm(t, r.built); err != nil {
					t.Fatalf("Confirm = %v", err)
				}
				r.pair = w.agentsPairOfRecord(t)
			}
			if tc.before != nil {
				tc.before(t, w)
			}
			r.err = w.removal(t, func(m *Removal) (err error) {
				r.end, err = tc.step(t, w, m)
				return err
			})
			tc.check(t, w, r)
		})
	}
}

func TestANotNewerAnswerSavesItsMarkAlone(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	if err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		s.KeepHostKeyDoc("db9", &hosts.KeptKeyDoc{Floor: 1})
		w.publisher().noteKeyDocAnswer(paths, s, botServer, enrol.ErrRefusedNotNewer)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s := w.state(t); !slices.Contains(s.NotNewer, botServer) || s.HostKeyDocs["db9"] != nil {
		t.Errorf("the saved state marks %q and keeps %+v for db9, want %s marked and nothing for db9", s.NotNewer, s.HostKeyDocs["db9"], botServer)
	}
}

func resend(t *testing.T, _ *keyWorld, m *Removal) (RemovalEnd, error) { return m.Resend(t.Context()) }

func (w *keyWorld) agentsPairOfRecord(t *testing.T) []byte {
	t.Helper()
	_, cuts := w.state(t).Recovery.Drops.Split()
	if len(cuts) != 1 {
		t.Fatalf("the drops hold %d cuts, want the agents pair", len(cuts))
	}
	e, err := keys.RecoveryEntry(w.paths.Owner, cuts[0], keys.RecordEntry)
	if err != nil {
		t.Fatal(err)
	}
	return e.GetObject()
}

func (w *keyWorld) posted(object []byte) bool {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	return slices.ContainsFunc(w.co.posted, func(e *commonv1.Entry) bool { return bytes.Equal(e.GetObject(), object) })
}

func (w *keyWorld) refusesAgentsPair(t *testing.T) {
	t.Helper()
	pair := w.agentsPairOfRecord(t)
	answer := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for _, e := range entries {
			result := &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED}
			if bytes.Equal(e.GetObject(), pair) {
				why := ownerv1.Refusal_REFUSAL_SCOPE
				result = &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}
			}
			resp.Results = append(resp.Results, result)
		}
		return resp, nil
	}
	w.co.answerRecords.Store(&answer)
}

func (w *keyWorld) refusesKeyDocs(why ownerv1.Refusal) {
	refuse := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
		return &ownerv1.PutHostKeyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	w.co.answerHostKey.Store(&refuse)
}

func (w *keyWorld) rejoins(t *testing.T, line string) {
	t.Helper()
	w.phonePublishes(t, func(d *policydoc.Doc) {
		admin := adminKeys(*d)
		for i := range admin {
			if admin[i].Label == "phone" {
				admin[i].Key = line
			}
		}
		d.AdminKeys = policydoc.NewList(admin...)
	})
}

func (w *keyWorld) storesPair(t *testing.T) {
	t.Helper()
	pair := w.keptChange(t).Pair
	draft, err := policydoc.ParseDraft(pair.GetPolicy().GetObject())
	if err != nil {
		t.Fatal(err)
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.put(draft.DraftDoc().Version, pair.GetPolicy())
	w.co.holdKeyList(pair.GetKeylist())
	w.co.held = append(w.co.held, pair.GetPolicy().GetObject())
}

func (w *keyWorld) rerunLands(t *testing.T) error {
	t.Helper()
	return w.removal(t, func(m *Removal) error {
		v, err := m.Phase(t.Context(), "")
		if err != nil || v.Phase != RemovalLanded {
			return fmt.Errorf("the rerun's phase is %d (%w), want the landed phase", v.Phase, err)
		}
		_, err = m.Land(t.Context())
		return err
	})
}
