package publish

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const deviceInviteID = "abababababababababababababababab"

func (w *world) followed(t *testing.T) policydoc.Parsed {
	t.Helper()
	p, s := w.publisher(), w.state(t)
	service, err := s.Service()
	if err != nil {
		t.Fatal(err)
	}
	ctx := w.context(t)
	readKey, err := p.Admin.OpenReadKey(ctx, w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	head, _, _, err := p.followHead(ctx, w.paths, service, &s, readKey.Read)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

func (w *world) followedAhead(t *testing.T) policydoc.Parsed {
	t.Helper()
	recorded := w.state(t)
	head := w.followed(t)
	if err := keys.Save(w.paths.Owner, recorded); err != nil {
		t.Fatal(err)
	}
	return head
}

func (w *world) approvalFor(p Publisher, id string, head policydoc.Parsed) *Approval {
	return &Approval{p: p, paths: w.paths, id: id, head: head}
}

func (w *world) deviceRun(t *testing.T, id string) (*Approval, join.Matched) {
	t.Helper()
	head := w.followed(t)
	return w.approvalFor(w.publisher(), id, head), deviceMatchOfInvite(t, w, head, id)
}

func fingerprintOfLine(t *testing.T, line string) string {
	t.Helper()
	k, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(k)
}

func TestTheDevicePublishCarriesNothingStagedOrEdited(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		world   func(t *testing.T) *world
		waits   bool
		require uint64
		asks    bool
	}{
		{"a helper's key at a threshold of 1", sealedWorld, false, 2, false},
		{"Tilism Access's key at a threshold of 1", cliSealedWorld, false, 2, true},
		{"a helper's key at a threshold of 2", func(t *testing.T) *world { return sealedWorld(t).raisedToTwo(t) }, true, 1, false},
		{"Tilism Access's key at a threshold of 2", func(t *testing.T) *world { return cliSealedWorld(t).raisedToTwo(t) }, true, 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			head := w.headDoc(t)
			w.stageKey(t, "staged")
			w.setState(t, func(s *keys.State) { s.Require = tc.require })
			w.writePolicy(t, changedFile)
			w.out.Reset()
			w.admin.In = strings.NewReader("y\n")
			approval, m := w.deviceRun(t, deviceInviteID)
			before, sent := len(w.asked(t)), len(w.co.requests)
			published, err := approval.PublishDevice(t.Context(), m)
			var signed []byte
			if tc.waits {
				if !errors.Is(err, ErrChangeWaits) || len(w.co.requests) != sent {
					t.Fatalf("PublishDevice = %v with %d requests sent, want %v and none", err, len(w.co.requests)-sent, ErrChangeWaits)
				}
				signed = w.keptChange(t).Pair.GetPolicy().GetObject()
			} else {
				if err != nil || len(w.co.requests) != sent+1 {
					t.Fatalf("PublishDevice = %v with %d requests sent, want 1 and no error\n%s", err, len(w.co.requests)-sent, w.out)
				}
				signed = w.co.requests[sent].GetPolicy().GetObject()
				if published.Head.Version != head.Version+1 || published.Head.Hash != policydoc.Hash(signed) {
					t.Errorf("PublishDevice returned the head %+v, want version %d with the hash of the policy that was sent", published.Head, head.Version+1)
				}
			}
			draft, err := policydoc.ParseDraft(signed)
			if err != nil {
				t.Fatal(err)
			}
			device := policy.Device{
				Admin: policydoc.AdminKey{Key: keyLine(m.Key()), Label: m.Label(), Kind: m.Kind()},
				Read:  policydoc.ReadKey{Key: m.ReadKey(), Device: m.Label(), SealKey: m.SealKey()},
			}
			if only, err := policy.Unchanged(device.AddedTo(head), draft.DraftDoc()); err != nil || !only {
				t.Errorf("the signed policy is the head with the device and nothing else = %v (%v), want true; it holds %d admin keys and threshold %d", only, err, draft.DraftDoc().AdminKeys.Len(), draft.DraftDoc().AdminThreshold)
			}
			words := "Adds the device " + m.Label() + ", admin key " + ssh.FingerprintSHA256(m.Key()) + ", read key " + fingerprintOfLine(t, m.ReadKey())
			if !strings.Contains(w.out.String(), words) {
				t.Errorf("the owner was shown %q, want it to say %q", w.out, words)
			}
			if asked := strings.Contains(w.out.String(), "Sign and publish this?"); asked != tc.asks {
				t.Errorf("the terminal asked = %v, want %v", asked, tc.asks)
			}
			wantCalls := 1
			if tc.asks {
				wantCalls = 0
			}
			if got := len(w.asked(t)) - before; got != wantCalls {
				t.Errorf("the helper was asked %d times, want %d", got, wantCalls)
			}
		})
	}
}

func TestAPublishOfOneChangeRefusesASourceThatChangesAField(t *testing.T) {
	t.Parallel()
	w := sealedWorld(t)
	p, s, followed := w.publisher(), w.state(t), w.followed(t)
	service, err := s.Service()
	if err != nil {
		t.Fatal(err)
	}
	readKey, err := p.Admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	head, hash, now := followed.Doc(), followed.Hash(), p.Admin.Now()
	device := deviceOf(deviceMatchOfInvite(t, w, followed, deviceInviteID))
	sealed := head
	sealed.ReadKeys = policy.WithOwnSealKey(sealed.ReadKeys, s)
	tests := []struct {
		name   string
		src    policy.Sources
		only   policydoc.Doc
		change string
	}{
		{"the device's keys", policy.DeviceSources(s, head, hash, now, p.Life, device), device.AddedTo(head), "the device's keys"},
		{"the seal key", policy.SealOnlySources(s, head, hash, now, p.Life), sealed, "the seal key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.src.AdminThreshold++
			_, err := p.overHeadAlone(t.Context(), w.paths, service, &s, readKey.Read, followed, tc.src, tc.only, tc.change)
			if want := "would change more than " + tc.change; err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("overHeadAlone = %v, want an error that says %q", err, want)
			}
		})
	}
}

func TestPublishDeviceRefusesAnAgentOrAnotherInvitesMatch(t *testing.T) {
	t.Parallel()
	w, _ := newAgentAddWorld(t)
	run, agentMatch := w.matched(t)
	defer func() { _ = run.Close() }()
	version := w.headDoc(t).Version
	otherDevice := deviceMatchOfInvite(t, w.world, run.head, deviceInviteID)
	for name, m := range map[string]join.Matched{"the agent's match of this run": agentMatch, "a device match of another invite_id": otherDevice} {
		t.Run(name, func(t *testing.T) {
			before, sent := len(w.asked(t)), len(w.co.requests)
			if _, err := run.PublishDevice(t.Context(), m); !errors.Is(err, errNotThisMatch) {
				t.Errorf("PublishDevice = %v, want %v", err, errNotThisMatch)
			}
			if len(w.asked(t)) != before || len(w.co.requests) != sent || w.headDoc(t).Version != version {
				t.Errorf("the helper was asked %d more times, %d requests were sent and the head is version %d, want none and version %d", len(w.asked(t))-before, len(w.co.requests)-sent, w.headDoc(t).Version, version)
			}
		})
	}
}

func (w *world) keepsAThresholdEdit(t *testing.T) {
	t.Helper()
	w.setState(t, func(s *keys.State) { s.Require = 1 })
	w.writePolicy(t, changedFile)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the threshold edit: publish = %v, want %v", err, ErrChangeWaits)
	}
	w.admin.In = strings.NewReader("y\n")
}

func TestADeviceMatchBesideAnotherKeptChange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		landed bool
	}{
		{"the change waits", false},
		{"the change landed", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := sealedWorld(t).raisedToTwo(t)
			w.keepsAThresholdEdit(t)
			kept, before, sent := w.keptChange(t), len(w.asked(t)), len(w.co.requests)
			head := w.followed(t)
			if tc.landed {
				doc, err := kept.Doc()
				if err != nil {
					t.Fatal(err)
				}
				backup, err := w.tryBackupSigner()
				if err != nil {
					t.Fatal(err)
				}
				w.co.put(doc.Version, alsoSignedBy(t, kept, w.phone, backup).Pair.Policy)
				head = w.followedAhead(t)
			}
			m := deviceMatchOfInvite(t, w, head, deviceInviteID)
			_, err := w.approvalFor(w.publisher(), deviceInviteID, head).PublishDevice(t.Context(), m)
			if tc.landed {
				if err != nil || len(w.co.requests) != sent+1 || !holdsDevice(w.headDoc(t), deviceOf(m)) {
					t.Fatalf("PublishDevice = %v with %d requests sent, want 1 and no error, and a head that holds the device", err, len(w.co.requests)-sent)
				}
				return
			}
			if !errors.Is(err, ErrOtherChangeWaits) || errors.Is(err, ErrChangeWaits) {
				t.Errorf("PublishDevice = %v, want %v and not %v", err, ErrOtherChangeWaits, ErrChangeWaits)
			}
			if len(w.asked(t)) != before || len(w.co.requests) != sent || w.keptChange(t).ID() != kept.ID() {
				t.Errorf("the helper was asked %d more times, %d requests were sent and the kept change is %s, want none and %s", len(w.asked(t))-before, len(w.co.requests)-sent, w.keptChange(t).ID(), kept.ID())
			}
		})
	}
}

func TestADevicePublishRefusesAHeadThatMovedSinceTheCode(t *testing.T) {
	t.Parallel()
	w := sealedWorld(t)
	approval, m := w.deviceRun(t, deviceInviteID)
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	before, sent := len(w.asked(t)), len(w.co.requests)
	_, err := approval.PublishDevice(t.Context(), m)
	if !errors.Is(err, ErrHeadMoved) {
		t.Fatalf("PublishDevice = %v, want %v", err, ErrHeadMoved)
	}
	if got := err.Error(); !strings.Contains(got, "device add") || strings.Contains(got, "host add") || strings.Contains(got, "policy.yaml") {
		t.Errorf("PublishDevice error = %q, want it to name device add and neither host add nor policy.yaml", got)
	}
	if len(w.asked(t)) != before || len(w.co.requests) != sent {
		t.Errorf("the helper was asked %d more times and %d requests were sent, want none", len(w.asked(t))-before, len(w.co.requests)-sent)
	}
}

func TestARerunFindsTheDevicesKeptPublish(t *testing.T) {
	t.Parallel()
	w := sealedWorld(t).raisedToTwo(t)
	approval, m := w.deviceRun(t, deviceInviteID)
	if _, err := approval.PublishDevice(t.Context(), m); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the first run: PublishDevice = %v, want %v", err, ErrChangeWaits)
	}
	kept := w.keptChange(t)
	tests := []struct {
		name  string
		match join.Matched
		want  error
	}{
		{"the same device", m, ErrChangeWaits},
		{"the same label for another key", deviceMatchOfInvite(t, w, approval.head, deviceInviteID), ErrOtherChangeWaits},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w.admin.In = strings.NewReader("y\n")
			w.out.Reset()
			before, sent := len(w.asked(t)), len(w.co.requests)
			_, err := approval.PublishDevice(t.Context(), tc.match)
			if !errors.Is(err, tc.want) {
				t.Errorf("the rerun: PublishDevice = %v, want %v", err, tc.want)
			}
			if len(w.asked(t)) != before || len(w.co.requests) != sent || w.keptChange(t).ID() != kept.ID() || strings.Contains(w.out.String(), "Adds the device") {
				t.Errorf("the helper was asked %d more times, %d requests were sent, the kept change is %s and the owner was shown %q, want none, %s and nothing of the device", len(w.asked(t))-before, len(w.co.requests)-sent, w.keptChange(t).ID(), w.out, kept.ID())
			}
		})
	}
	t.Run("the phone co-signed it and it is the head", func(t *testing.T) {
		doc, err := kept.Doc()
		if err != nil {
			t.Fatal(err)
		}
		w.co.put(doc.Version, alsoSignedBy(t, kept, w.phone).Pair.Policy)
		w.out.Reset()
		before, sent := len(w.asked(t)), len(w.co.requests)
		head := w.followedAhead(t)
		published, err := w.approvalFor(w.publisher(), deviceInviteID, head).PublishDevice(t.Context(), m)
		if err != nil || published.Head.Hash != head.Hash() || len(w.asked(t)) != before || len(w.co.requests) != sent {
			t.Errorf("the rerun: PublishDevice = %+v, %v with %d requests sent and the helper asked %d more times, want the head %s, no error and none", published.Head, err, len(w.co.requests)-sent, len(w.asked(t))-before, head.Hash())
		}
	})
}
