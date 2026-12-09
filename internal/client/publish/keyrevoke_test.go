package publish

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/recovery"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type keyWorld struct {
	*revokeWorld
	phoneLine, phoneRead string
}

func newKeyWorld(t *testing.T, lostFirst bool, edit ...func(*policydoc.Doc)) *keyWorld {
	t.Helper()
	phoneRead := p384LineOf(t)
	rw := newRevokeWorld(t, append([]func(*policydoc.Doc){func(d *policydoc.Doc) {
		relabel := map[string]string{"mac": "backup-1", "backup-1": "laptop"}
		admin := adminKeys(*d)
		for i := range admin {
			if to, ok := relabel[admin[i].Label]; ok {
				admin[i].Label = to
			}
		}
		d.AdminKeys = policydoc.NewList(admin...)
		var reads []policydoc.ReadKey
		for _, r := range d.ReadKeys.All() {
			r.Device = "laptop"
			reads = append(reads, r)
		}
		d.ReadKeys = policydoc.NewList(append(reads, policydoc.ReadKey{Key: phoneRead, Device: "phone"})...)
	}}, edit...)...)
	rw.setState(t, func(s *keys.State) {
		s.Keys[1].Label, s.Keys[2].Label = "backup-1", "laptop"
		if lostFirst {
			s.Keys[1], s.Keys[2] = s.Keys[2], s.Keys[1]
		}
	})
	rw.serveKeyLists(t, true, false)
	rw.answer("n", "y", "y")
	return &keyWorld{revokeWorld: rw, phoneLine: lineOf(rw.phone.PublicKey()), phoneRead: phoneRead}
}

func (w *world) answer(lines ...string) {
	w.admin.In = strings.NewReader(strings.Join(lines, "\n") + "\n")
}

// waitingPair has a publish sign a pair that the coordinator can't take, so that it waits. It fails the test unless a signed
// change is kept, so a refusal before the signing can't pass for a waiting pair.
func (w *revokeWorld) waitingPair(t *testing.T) {
	t.Helper()
	w.writePolicy(t, w.original+"break_glass: ["+emergencyKey(t)+"]\n")
	w.co.downPublish.Store(true)
	w.answer("y")
	if err := w.publisher().Publish(t.Context()); err == nil {
		t.Fatal("the publish succeeded against a coordinator that refuses to take a policy")
	}
	if w.keptChange(t).Pair == nil {
		t.Fatal("the publish kept a change that holds no signed pair, so no pair waits")
	}
	w.co.downPublish.Store(false)
	w.answer("n", "y", "y")
}

func labelsOf(doc policydoc.Doc) []string {
	var out []string
	for _, k := range adminKeys(doc) {
		out = append(out, k.Label)
	}
	slices.Sort(out)
	return out
}

func readKeysSlice(doc policydoc.Doc) []policydoc.ReadKey {
	var out []policydoc.ReadKey
	for _, r := range doc.ReadKeys.All() {
		out = append(out, r)
	}
	return out
}

func readKeysOf(doc policydoc.Doc) []string {
	var out []string
	for _, r := range doc.ReadKeys.All() {
		out = append(out, r.Device+":"+r.Key)
	}
	slices.Sort(out)
	return out
}

func TestKeyRevokeHostsSkipTheKeyUntilThePolicyWithoutItReaches(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	before := hostGrants(t, w.headDoc(t))
	if err := w.publisher().RevokeKey(t.Context(), "phone"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if len(w.co.posted) != 1 || w.postedNamespace(t, 0) != bundle.NamespaceRevokeOwner {
		t.Fatalf("the coordinator took %d records, want 1 in the owner namespace", len(w.co.posted))
	}
	if got := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner)); !slices.Equal(got, []bundle.Target{{Key: w.phoneLine}}) {
		t.Errorf("the record holds %+v, want the 1 entry for phone's key", got)
	}
	entry := w.co.posted[0]
	verified, err := w.verifier.VerifyAll(t.Context(), []ssh.PublicKey{signertest.PublicKey()}, bundle.NamespaceRevokeOwner, entry.GetObject(), entry.GetSigs(), 1)
	if err != nil {
		t.Fatalf("the record is not signed by the key of this device that is left: %v", err)
	}
	parsed, err := bundle.Parse(verified)
	if err != nil {
		t.Fatal(err)
	}
	after := hostGrants(t, w.headDoc(t))
	for _, row := range []struct {
		name    string
		grants  bundle.Grants
		revoked bool
	}{{"the grants document that holds the key", before, false}, {"the grants document of the policy without it", after, true}} {
		rec, err := bundle.Admit(row.grants, nil, parsed, w.now)
		if err != nil {
			t.Fatalf("%s: a host refuses the record: %v", row.name, err)
		}
		out, err := render.Render(render.Input{Grants: row.grants, Revoked: bundle.Revoke(row.grants, []bundle.Record{rec}, w.now), Now: w.now, Live: "/etc/tlmaccess/current"})
		if err != nil {
			t.Fatal(err)
		}
		if got := krlRevokes(t, buildKRL(t, out.KRL), w.phoneLine); got != row.revoked {
			t.Errorf("under %s the KRL revokes phone's key = %v, want %v", row.name, got, row.revoked)
		}
	}
}

func TestKeyRevokeDropsTheKeyAndItsDevicesReadKeyAndTheMarkStaysUntilTheFollowerSeesTheHead(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	ownRead := lineOf(w.read.PublicKey())
	if err := w.publisher().RevokeKey(t.Context(), "phone"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if told := w.out.String(); !strings.Contains(told, `removes the key "phone"`) || !strings.Contains(told, "also signed out of your account") || !strings.Contains(told, "threshold stays at 1") {
		t.Errorf("the owner was shown %q, want the key, its device's read key and the threshold", told)
	}
	doc := w.headDoc(t)
	if got, want := labelsOf(doc), []string{"backup-1", "backup-2", "laptop"}; !slices.Equal(got, want) || doc.AdminThreshold != 1 {
		t.Errorf("the head holds the admin keys %v at %d, want %v at 1", got, doc.AdminThreshold, want)
	}
	if got, want := readKeysOf(doc), []string{"laptop:" + ownRead}; !slices.Equal(got, want) {
		t.Errorf("the head holds the read keys %v, want only this device's, %v", got, want)
	}
	var listed bytes.Buffer
	lister := w.admin
	lister.Out = &listed
	if err := lister.List(true); err != nil {
		t.Fatalf("key list --json: %v", err)
	}
	var list struct {
		AdminKeys []struct {
			Label     string `json:"label"`
			Published bool   `json:"published"`
		} `json:"admin_keys"`
	}
	if err := json.Unmarshal(listed.Bytes(), &list); err != nil {
		t.Fatalf("key list --json printed %q: %v", listed.String(), err)
	}
	for _, k := range list.AdminKeys {
		if k.Label == "phone" || !k.Published {
			t.Errorf("right after the revoke the list holds %+v, want only this device's own keys, all published", list.AdminKeys)
			break
		}
	}
	if s, wantMarks := w.state(t), []string{w.phoneLine, w.phoneRead}; !slices.Equal(s.Removing, wantMarks) {
		t.Errorf("after the answer STORED the state marks %v, want the marks %v, until the follower reads the head", s.Removing, wantMarks)
	}
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); err != nil {
		t.Fatalf("following the head: %v", err)
	}
	if s := w.state(t); len(s.Removing) != 0 || slices.ContainsFunc(s.Keys, func(k keys.Key) bool { return k.Label == "phone" }) {
		t.Errorf("after the follower verified the head the state marks %v and holds %d keys, want no marks and no key of phone's", s.Removing, len(s.Keys))
	}
}

func TestKeyRevokeOfTheKeyThisDeviceSignsWithIsSignedByTheKeyThatIsLeft(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, true, func(d *policydoc.Doc) {
		admin := adminKeys(*d)
		for i := range admin {
			if admin[i].Label == "laptop" {
				admin[i].Kind = "software"
			}
		}
		d.AdminKeys = policydoc.NewList(admin...)
	})
	w.answer("y", "y")
	if err := w.publisher().RevokeKey(t.Context(), "laptop"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	doc := w.headDoc(t)
	ownRead := lineOf(w.read.PublicKey())
	if got, want := labelsOf(doc), []string{"backup-1", "backup-2", "phone"}; !slices.Equal(got, want) {
		t.Errorf("the head holds the admin keys %v, want %v", got, want)
	}
	if got := readKeysOf(doc); !slices.Contains(got, "backup-1:"+ownRead) || !slices.Contains(got, "phone:"+w.phoneRead) || len(got) != 2 {
		t.Errorf("the head holds the read keys %v, want this device's moved to backup-1 and phone's kept", got)
	}
	helper := []ssh.PublicKey{signertest.PublicKey()}
	record := w.co.posted[0]
	if _, err := w.verifier.VerifyAll(t.Context(), helper, bundle.NamespaceRevokeOwner, record.GetObject(), record.GetSigs(), 1); err != nil {
		t.Errorf("the record is not signed by backup-1 alone: %v", err)
	}
	last := w.co.requests[len(w.co.requests)-1].GetPolicy()
	if _, err := w.verifier.VerifyAll(t.Context(), helper, policydoc.Namespace, last.GetObject(), last.GetSigs(), 1); err != nil {
		t.Errorf("the policy is not signed by backup-1 alone: %v", err)
	}
}

func TestNextThresholdNeverLeavesAThresholdThatNeedsEveryKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		heads   int
		need    uint64
		removed int
		staged  int
		require uint64
		want    uint64
	}{
		{name: "2 of 3 with 1 removed would be 2 of 2", heads: 3, need: 2, removed: 1, want: 1},
		{name: "3 of 3 with 1 removed is capped at the 2 that stay, which would be 2 of 2", heads: 3, need: 3, removed: 1, want: 1},
		{name: "2 of 4 with 1 removed is 2 of 3 and stands", heads: 4, need: 2, removed: 1, want: 0},
		{name: "1 of 2 with 1 removed is 1 of 1, which no rule refuses", heads: 2, need: 1, removed: 1, want: 0},
		{name: "2 of 3 with 1 removed and 1 staged is 2 of 3 and stands", heads: 3, need: 2, removed: 1, staged: 1, want: 0},
		{name: "a require of 2 from 2 of 4 with 1 removed is 2 of 3 and stands as the state has it", heads: 4, need: 2, removed: 1, require: 2, want: 2},
		{name: "a require of 3 from 2 of 4 with 1 removed would be 3 of 3", heads: 4, need: 2, removed: 1, require: 3, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var head policydoc.Doc
			var admins []policydoc.AdminKey
			s := keys.State{Require: tc.require}
			for i := range tc.heads {
				k := policydoc.AdminKey{Key: newKeyLine(t), Label: "key-" + string(rune('a'+i)), Kind: "software"}
				admins = append(admins, k)
				if i < tc.removed {
					if err := s.MarkRemoving(k.Key); err != nil {
						t.Fatal(err)
					}
				}
			}
			for range tc.staged {
				s.Keys = append(s.Keys, keys.Key{Pub: newKeyLine(t), Staged: true})
			}
			head.AdminKeys, head.AdminThreshold = policydoc.NewList(admins...), tc.need
			if got := nextThreshold(s, head); got != tc.want {
				t.Errorf("nextThreshold = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestKeyRevokeNeverLeavesAThresholdThatNeedsEveryKey(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	w.serveKeyLists(t, true, false)
	w.answer("y", "y")
	err := w.publisher().RevokeKey(t.Context(), "phone")
	if !errors.Is(err, ErrChangeWaits) || !AfterRecord(err) {
		t.Fatalf("RevokeKey = %v, want a change that waits, after the record", err)
	}
	if !strings.Contains(w.out.String(), "The admin threshold goes from 2 to 1") {
		t.Errorf("the owner was shown %q before the record was signed, want the threshold drop from 2 to 1", w.out)
	}
	doc, derr := w.keptChange(t).Doc()
	if derr != nil {
		t.Fatal(derr)
	}
	if got, want := labelsOf(doc), []string{"backup-1", "mac"}; !slices.Equal(got, want) || doc.AdminThreshold != 1 {
		t.Errorf("the kept change holds the admin keys %v at %d, want %v at 1", got, doc.AdminThreshold, want)
	}
	if len(w.co.posted) != 1 || len(w.co.requests) != 1 || !strings.Contains(w.out.String(), "keeps reading") {
		t.Errorf("the coordinator took %d records and %d policies, and the owner was told %q, want 1 and 1 and the read key's reach", len(w.co.posted), len(w.co.requests), w.out.String())
	}
}

func TestKeyRevokeBesideAChangeThatWaitsPostsTheRecordAndKeepsTheMark(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	w.serveKeyLists(t, true, false)
	w.keepAWaitingChange(t)
	w.answer("y", "y")
	err := w.publisher().RevokeKey(t.Context(), "phone")
	if err == nil || !AfterRecord(err) || !strings.Contains(err.Error(), "tilism change cancel c-") {
		t.Fatalf("RevokeKey = %v, want an error after the record that names tilism change cancel", err)
	}
	s := w.state(t)
	if len(w.co.posted) != 1 || len(w.co.requests) != 1 || len(s.Removing) != 1 {
		t.Errorf("the coordinator took %d records and %d policies and the state marks %v, want 1 record, only the first policy and 1 mark", len(w.co.posted), len(w.co.requests), s.Removing)
	}
}

func TestKeyRevokeThatCannotPostMarksNothing(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		return nil, errors.New("the store is down")
	}
	w.co.answerRecords.Store(&fail)
	before := w.state(t)
	err := w.publisher().RevokeKey(t.Context(), "phone")
	if err == nil || AfterRecord(err) || errors.Is(err, ErrRecordHeld) ||
		!strings.Contains(err.Error(), "the key is not marked") || !strings.Contains(err.Error(), "the next tilism publish posts it") ||
		!strings.Contains(err.Error(), "revokes every key that you chose in the review") {
		t.Fatalf("RevokeKey = %v, want a plain error that says the key is not marked, that the held record waits for the next publish and that it already revokes the keys of the review", err)
	}
	after := w.state(t)
	if len(after.Removing) != 0 || after.Require != before.Require || len(w.co.requests) != 1 {
		t.Errorf("the state marks %v and asks %d, and the coordinator took %d policies, want no marks, %d asked and the first policy alone", after.Removing, after.Require, len(w.co.requests), before.Require)
	}
}

func TestKeyRevokeRefusesBeforeAnythingIsSigned(t *testing.T) {
	t.Parallel()
	restrict := func(threshold uint64, labels ...string) func(t *testing.T) *world {
		return func(t *testing.T) *world {
			w := publishedWorld(t)
			w.phonePublishes(t, func(d *policydoc.Doc) {
				var kept []policydoc.AdminKey
				for _, k := range adminKeys(*d) {
					if slices.Contains(labels, k.Label) {
						kept = append(kept, k)
					}
				}
				d.AdminKeys, d.AdminThreshold = policydoc.NewList(kept...), threshold
				var reads []policydoc.ReadKey
				for _, r := range d.ReadKeys.All() {
					r.Device = "mac"
					reads = append(reads, r)
				}
				d.ReadKeys = policydoc.NewList(reads...)
			})
			return w
		}
	}
	tests := []struct {
		name  string
		world func(t *testing.T) *world
		label string
		want  string
	}{
		{"an agent's name", func(t *testing.T) *world { return newKeyWorld(t, false).world }, botName, "has no admin key called"},
		{"a label that no key has", func(t *testing.T) *world { return newKeyWorld(t, false).world }, "ghost", "has no admin key called"},
		{"a key that waits for the next publish", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.stageKey(t, "tablet")
			return w
		}, "tablet", "has no admin key called"},
		{"the only admin key", restrict(1, "mac"), "mac", "the only admin key"},
		{"a head that needs both of its 2 keys", restrict(2, "phone", "mac"), "phone", "can't sign its own removal"},
		{"a head whose other keys are being revoked already", func(t *testing.T) *world {
			w := thresholdTwoWorld(t)
			line := adminLine(w.headDoc(t), "backup-1")
			w.setState(t, func(s *keys.State) {
				if err := s.MarkRemoving(line); err != nil {
					t.Fatal(err)
				}
			})
			return w
		}, "phone", "can't sign its own removal"},
		{"the only recovery key, whose removal only a recovery key can sign", func(t *testing.T) *world {
			w := publishedWorld(t)
			w.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "backup-2") })
			w.follow(t)
			return w
		}, "backup-1", "so nothing was revoked. A lost recovery key can't sign its own removal"},
		{"an answer of no, with a threshold that would drop", func(t *testing.T) *world {
			w := thresholdTwoWorld(t)
			w.serveKeyLists(t, true, false)
			w.answer("n")
			return w
		}, "phone", "not confirmed, so nothing was revoked"},
		{"an answer to the review that is no y or n", func(t *testing.T) *world {
			w := newKeyWorld(t, false)
			w.answer("maybe")
			return w.world
		}, "phone", "is not an answer"},
		{"no key list of the key that signs here, which the service may be withholding", func(t *testing.T) *world {
			w := newKeyWorld(t, false)
			w.serveKeyLists(t, false, true)
			return w.world
		}, "phone", "may be withholding it"},
		{"a device whose keys the tilism app holds, whose helper refuses the record", func(t *testing.T) *world {
			w := newKeyWorld(t, false).world
			pin, err := signer.Pin(signertest.OtherPublicKey())
			if err != nil {
				t.Fatal(err)
			}
			w.setState(t, func(s *keys.State) {
				s.ReadKey, s.ReadKeyStore = lineOf(signertest.OtherPublicKey()), "helper"
				s.ReadKeySigner = &signer.Config{Kind: signer.KindExec, Cmd: w.helper.cmd(), Pub: pin}
			})
			return w
		}, "phone", "This Mac's keys are in the Tilism Access app. Use Remove… on the device's row."},
		{"no terminal to confirm on", func(t *testing.T) *world {
			w := newKeyWorld(t, false).world
			w.admin.Terminal = false
			return w
		}, "phone", "needs a terminal"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			asked, before := w.asked(t), w.state(t)
			err := w.publisher().RevokeKey(t.Context(), tc.label)
			if err == nil || AfterRecord(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RevokeKey(%q) = %v, want a refusal saying %q", tc.label, err, tc.want)
			}
			if s := w.state(t); len(w.co.posted) != 0 || !slices.Equal(s.Removing, before.Removing) || s.Require != before.Require || !slices.Equal(w.asked(t), asked) {
				t.Errorf("the coordinator took %d records, the state marks %v and asks %d, and the helper was asked %v, want no record, the marks %v, %d asked and nothing asked of the helper", len(w.co.posted), s.Removing, s.Require, w.asked(t), before.Removing, before.Require)
			}
		})
	}
}

type hookedInput struct {
	io.Reader
	hook func()
}

func (h *hookedInput) Read(p []byte) (int, error) {
	if h.hook != nil {
		h.hook()
		h.hook = nil
	}
	return h.Reader.Read(p)
}

func TestKeyRevokeIsDoneOnlyWhenTheHeadLacksTheKeyAndSaysSoOfASignedPairThatWaited(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		setup   func(t *testing.T, w *keyWorld)
		wantErr string
	}{
		{"a pair signed before the key was marked", func(t *testing.T, w *keyWorld) { w.waitingPair(t) }, "not the ones that this device holds now"},
		{"a pair that another device published as the head while the owner was asked", func(t *testing.T, w *keyWorld) {
			w.waitingPair(t)
			kept := w.keptChange(t)
			doc, err := kept.Doc()
			if err != nil {
				t.Fatal(err)
			}
			publishPair := func() {
				w.co.put(doc.Version, kept.Pair.GetPolicy())
				for _, g := range kept.Grants {
					if _, err := w.co.PublishGrants(t.Context(), g.Request); err != nil {
						t.Error(err)
					}
				}
			}
			w.admin.In = &hookedInput{Reader: strings.NewReader("n\ny\ny\n"), hook: publishPair}
		}, ErrHeadHoldsKey.Error()},
		{"a pair that an earlier revoke of the key signed without it", func(t *testing.T, w *keyWorld) {
			w.co.downPublish.Store(true)
			if err := w.publisher().RevokeKey(t.Context(), "phone"); !AfterRecord(err) {
				t.Fatalf("the first revoke = %v, want an error after its record", err)
			}
			w.co.downPublish.Store(false)
			w.answer("n", "y", "y")
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t, false)
			tc.setup(t, w)
			w.out.Reset()
			err := w.publisher().RevokeKey(t.Context(), "phone")
			headLacksKey := !slices.Contains(labelsOf(w.headDoc(t)), "phone")
			if (err == nil) != headLacksKey {
				t.Errorf("RevokeKey = %v while the head lacks phone's key = %v, want success only when it does", err, headLacksKey)
			}
			told := w.out.String()
			if !headLacksKey && !w.state(t).IsRemoving(w.phoneLine) {
				t.Errorf("the head still holds phone's key and the state marks %v, want the key marked until a head lacks it", w.state(t).Removing)
			}
			if !headLacksKey && strings.Contains(told, "Published the policy without the key") {
				t.Errorf("the owner was told %q while the head holds the key, want no word that it was published", told)
			}
			switch {
			case tc.wantErr == "" && (err != nil || !strings.Contains(told, "Published the policy without the key") || strings.Contains(told, "still holds")):
				t.Errorf("RevokeKey = %v and the owner was told %q, want it done and said so", err, told)
			case tc.wantErr != "" && (!AfterRecord(err) || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("RevokeKey = %v, want an error after the record that says %q", err, tc.wantErr)
			}
		})
	}
}

func TestKeyRevokeWhoseHeadCannotBeReadAfterThePublishIsNotDone(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	record := filepath.Join(w.paths.Owner, localstate.FollowerFile)
	afterStore := func() error {
		if err := os.RemoveAll(record); err != nil {
			return err
		}
		return os.Mkdir(record, 0o700)
	}
	w.co.afterStore.Store(&afterStore)
	err := w.publisher().RevokeKey(t.Context(), "phone")
	if err == nil || !AfterRecord(err) || errors.Is(err, ErrHeadHoldsKey) || !strings.Contains(err.Error(), "could not be read") || strings.Contains(w.out.String(), "Published the policy without") {
		t.Errorf("RevokeKey = %v and the owner was told %q, want an error after the record that says the head could not be read, and no word that it was published", err, w.out.String())
	}
}

func TestKeyRevokeWhoseMarkCannotBeSavedIsAnErrorAfterTheRecordAndPublishesNothing(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	state := filepath.Join(w.paths.Owner, localstate.StateFile)
	stored := func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		if err := os.Remove(state); err != nil {
			return nil, err
		}
		if err := os.Mkdir(state, 0o700); err != nil {
			return nil, err
		}
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for range entries {
			resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_STORED})
		}
		return resp, nil
	}
	w.co.answerRecords.Store(&stored)
	err := w.publisher().RevokeKey(t.Context(), "phone")
	if !errors.Is(err, ErrMarkNotSaved) || !AfterRecord(err) || len(w.co.posted) != 1 || len(w.co.requests) != 1 {
		t.Errorf("RevokeKey = %v with %d records and %d policies at the coordinator, want %v after the record, 1 record and only the first policy", err, len(w.co.posted), len(w.co.requests), ErrMarkNotSaved)
	}
}

func TestKeyRevokeWhoseSweepCannotDeleteAStaleRecordFileMarksTheKeyAndPublishes(t *testing.T) {
	t.Parallel()
	w := newKeyWorld(t, false)
	w.setState(t, func(s *keys.State) {
		s.Recovery = &keys.Recovery{Publish: &keys.RecordedPublish{Version: 2, Hash: "sha256:" + strings.Repeat("ab", 32), KeyList: "sha256:" + strings.Repeat("cd", 32)}}
	})
	if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.RecoveryDir), []byte("a file where the directory goes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.publisher().RevokeKey(t.Context(), "phone"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if got, want := labelsOf(w.headDoc(t)), []string{"backup-1", "backup-2", "laptop"}; !slices.Equal(got, want) {
		t.Errorf("the head holds the admin keys %v, want %v, the policy without the key", got, want)
	}
	if told := w.out.String(); !strings.Contains(told, "still on disk") {
		t.Errorf("the owner was told %q, want that a file of the recovery record is still on disk", told)
	}
}

func (w *world) serveKeyLists(t *testing.T, helper, phone bool) {
	t.Helper()
	first := w.co.requests[0].GetKeylist()
	if len(first.GetSigs()) == 0 {
		t.Fatal("the first publish sent a key list that nobody signed")
	}
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	w.co.keyLists = nil
	if helper {
		w.co.holdKeyList(&commonv1.Entry{Object: first.GetObject(), Sigs: first.GetSigs()[:1]})
	}
	if phone {
		sig, err := sshsig.Sign(w.phone, policydoc.KeyListNamespace, first.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		w.co.holdKeyList(&commonv1.Entry{Object: first.GetObject(), Sigs: [][]byte{sig}})
	}
}

func TestKeyRevokeDropsTheAgentsThatOnlyTheLostKeyAddedAndRestoresPolicyYAMLWhenThePublishDoesNot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		publish string
		dropped bool
	}{
		{"the owner confirms the publish", "y", true},
		{"the owner refuses the publish", "n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t, false)
			w.helper.withoutBatches(t)
			w.answer("y", "y", tc.publish)
			err := w.publisher().RevokeKey(t.Context(), "phone")
			if (err == nil) != tc.dropped {
				t.Fatalf("RevokeKey = %v, want success = %v", err, tc.dropped)
			}
			told := w.out.String()
			if !strings.Contains(told, `version 2, signed by "phone"`) || !strings.Contains(told, `It also drops the key of the agent "bot"`) {
				t.Errorf("the owner was shown %q, want the version that the phone signed and the agent that goes with it", told)
			}
			got := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner))
			if len(w.co.posted) != 1 || len(got) != 2 || !slices.Contains(got, bundle.Target{Key: w.phoneLine}) || !slices.Contains(got, bundle.Target{Key: w.botLine}) {
				t.Errorf("the coordinator took %d records holding %+v, want 1 with the keys of the phone and of bot", len(w.co.posted), got)
			}
			_, held := w.headDoc(t).Agents.Get(botName)
			file, readErr := os.ReadFile(filepath.Join(w.paths.Owner, policyFile))
			if readErr != nil || held == tc.dropped || (string(file) == w.original) == tc.dropped {
				t.Errorf("the head holds the agent = %v and policy.yaml is the original = %v (%v), want neither when the agent is dropped, and both otherwise", held, string(file) == w.original, readErr)
			}
			if s := w.state(t); !s.IsRemoving(w.phoneLine) || s.IsRemoving(w.botLine) {
				t.Errorf("the state marks %v, want the phone's key and no agent's", s.Removing)
			}
		})
	}
}

func TestKeyRevokeLeavesTheAgentOfPolicyYAMLThatHoldsAnotherKey(t *testing.T) {
	t.Parallel()
	swapped := keyLineOf(t)
	w := newKeyWorld(t, false, func(d *policydoc.Doc) {
		d.Agents = entries(t, policydoc.Entry[policydoc.Agent]{Name: botName, Value: policydoc.Agent{Key: swapped}})
	})
	w.answer("y", "y", "y")
	if err := w.publisher().RevokeKey(t.Context(), "phone"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if told := w.out.String(); !strings.Contains(told, `It also revokes the key of the agent "bot"`) || !strings.Contains(told, "another key, so that agent stays") {
		t.Errorf("the owner was shown %q, want that the key of bot is revoked and the agent of policy.yaml stays", told)
	}
	if got := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner)); len(got) != 2 || !slices.Contains(got, bundle.Target{Key: swapped}) {
		t.Errorf("the record holds %+v, want the phone's key and the key that the phone gave bot", got)
	}
	head, _ := w.headDoc(t).Agents.Get(botName)
	file, err := os.ReadFile(filepath.Join(w.paths.Owner, policyFile))
	if err != nil || head.Key != w.botLine || string(file) != w.original {
		t.Errorf("the head's bot has the key of policy.yaml's = %v and policy.yaml is the original = %v (%v), want both", head.Key == w.botLine, string(file) == w.original, err)
	}
}

func TestKeyRevokeTellsOfTheDelegationsThatTheFileDropsAndNotOfTheHeadsOwn(t *testing.T) {
	t.Parallel()
	onlyKey, goneKey, builderKey := keyLineOf(t), keyLineOf(t), keyLineOf(t)
	w := newKeyWorld(t, false, func(d *policydoc.Doc) {
		var held []policydoc.Entry[policydoc.Delegation]
		for e := range d.Delegations.All() {
			held = append(held, e)
		}
		d.Delegations = entries(t, append(held, policydoc.Entry[policydoc.Delegation]{Name: "only", Value: policydoc.Delegation{
			Keys: policydoc.NewList(onlyKey), Quorum: 1, Expires: d.Expires,
			Scope: policydoc.Scope{Hosts: policydoc.NewList("*"), Kinds: policydoc.NewList("cert"), Agents: policydoc.NewList(botName)}}})...)
	})
	expires := time.Unix(w.headDoc(t).Expires, 0).UTC().Format(time.RFC3339)
	delegation := func(id, key, agents string) string {
		return "  " + id + ":\n    keys: [" + key + "]\n    quorum: 1\n    expires: " + expires + "\n    scope: {hosts: [\"*\"], kinds: [cert], agents: [" + agents + "]}\n"
	}
	botEntry := "  " + botName + ": {key: " + w.botLine + "}\n"
	w.writePolicy(t, strings.Replace(w.original, botEntry, botEntry+"  builder: {key: "+builderKey+"}\n", 1)+
		delegation("only", onlyKey, botName+", builder")+delegation("gone", goneKey, botName))
	w.answer("y", "y", "y")
	if err := w.publisher().RevokeKey(t.Context(), "phone"); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	told := w.out.String()
	if strings.Contains(told, `drops the delegation "only"`) || !strings.Contains(told, `It also drops the delegation "gone" and its keys`) {
		t.Errorf("the owner was shown %q, want the delegation gone dropped and the delegation only not", told)
	}
	head := w.headDoc(t)
	if got, want := delegationNamesOf(head), []string{"ci", "only"}; !slices.Equal(got, want) || !slices.Equal(scopeEntriesOf(head), []string{"only/builder"}) {
		t.Errorf("the head holds the delegations %v with the scope entries %v, want %v with only/builder", got, scopeEntriesOf(head), want)
	}
}

func TestKeyRevokeSaysWhichRecoveryKeyOnlyTheLostKeysVersionAddedStays(t *testing.T) {
	t.Parallel()
	recoveryKey := keyLineOf(t)
	w := newKeyWorld(t, false, keyIsRecovery("phone"))
	w.phonePublishes(t, withARecoveryKey(recoveryKey))
	w.answer("y", "y")
	if err := w.publisher().RevokeKey(t.Context(), "phone"); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("RevokeKey = %v, want a change that waits", err)
	}
	want := "The " + recovery.Key{Kind: recovery.Admin, Line: recoveryKey, Name: "backup-3"}.String() + " stays, because it is a recovery key of the head and no record may revoke it."
	got := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner))
	if told := w.out.String(); !strings.Contains(told, want) || slices.Contains(got, bundle.Target{Key: recoveryKey}) {
		t.Errorf("the owner was shown %q and the record holds %+v, want the line %q and no revocation of the recovery key", told, got, want)
	}
}

func TestKeyRevokeDropsTheAdminAndReadKeysThatOnlyTheLostKeyAdded(t *testing.T) {
	t.Parallel()
	tablet, tabletRead := keyLineOf(t), p384LineOf(t)
	addTablet := func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: tablet, Label: "tablet", Kind: "software"})...)
		d.ReadKeys = policydoc.NewList(append(readKeysSlice(*d), policydoc.ReadKey{Key: tabletRead, Device: "tablet"})...)
	}
	tests := []struct {
		name      string
		threshold uint64
		answers   []string
		waits     bool
		inRecord  bool
		adminGone bool
	}{
		{"room for the admin key", 1, []string{"y", "y", "y", "y", "y"}, false, true, true},
		{"no room for the admin key", 3, []string{"y", "y", "y", "y"}, true, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newKeyWorld(t, false, addTablet)
			if tc.threshold != 1 {
				w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = tc.threshold; withoutAdmin(d, "backup-2") })
			}
			w.answer(tc.answers...)
			err := w.publisher().RevokeKey(t.Context(), "phone")
			if tc.waits != errors.Is(err, ErrChangeWaits) || (err != nil && !tc.waits) {
				t.Fatalf("RevokeKey = %v, want a change that waits = %v", err, tc.waits)
			}
			got := targets(w.postedRevocation(t, 0, bundle.KindRevokeOwner))
			if has := slices.Contains(got, bundle.Target{Key: tablet}); has != tc.inRecord || !slices.Contains(got, bundle.Target{Key: w.botLine}) {
				t.Errorf("the record holds %+v, want the tablet's admin key = %v and the agent's", got, tc.inRecord)
			}
			if stays := strings.Contains(w.out.String(), "stays, because"); stays == tc.inRecord {
				t.Errorf("the owner was told %q, want that the admin key stays = %v", w.out.String(), !tc.inRecord)
			}
			if tc.waits {
				return
			}
			doc := w.headDoc(t)
			_, agentHeld := doc.Agents.Get(botName)
			if slices.Contains(labelsOf(doc), "tablet") == tc.adminGone || slices.ContainsFunc(readKeysOf(doc), func(r string) bool { return strings.HasSuffix(r, tabletRead) }) || agentHeld {
				t.Errorf("the head holds the admin keys %v, the read keys %v and the agent = %v, want none of the tablet's read key and of the agent, and its admin key gone = %v", labelsOf(doc), readKeysOf(doc), agentHeld, tc.adminGone)
			}
		})
	}
}
