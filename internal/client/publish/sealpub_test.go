package publish

import (
	"cmp"
	"crypto/ecdsa"
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
)

func sealKeyNamed(t *testing.T, label string) string {
	t.Helper()
	point, err := sealKeyFor(label).PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(point)
}

func sealKeyFor(label string) *ecdsa.PrivateKey { return signertest.Key("seal key " + label) }

func macFirst(s *keys.State) {
	i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "mac" })
	s.Keys[0], s.Keys[i] = s.Keys[i], s.Keys[0]
}

func (w *world) helperCalls(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(w.helper.logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var subs []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if sub, _, _ := strings.Cut(line, " "); sub != "" {
			subs = append(subs, sub)
		}
	}
	return subs
}

func (w *world) sealPubs(t *testing.T) int {
	t.Helper()
	n := 0
	for _, sub := range w.helperCalls(t) {
		if sub == "seal-pub" {
			n++
		}
	}
	return n
}

func (w *world) headSealKey(t *testing.T) string {
	t.Helper()
	s := w.state(t)
	for _, r := range w.headDoc(t).ReadKeys.All() {
		if names.SameKey(r.Key, s.ReadKey) {
			return r.SealKey
		}
	}
	t.Fatal("the head holds no read key of this device")
	return ""
}

func helperWorld(t *testing.T, first string) *world {
	t.Helper()
	w := newWorld(t, "", macFirst)
	w.helper.set(t, signertest.SealPubEnv, first)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	return w
}

func TestAFirstPublishWritesTheSealKeyItsHelperAnswers(t *testing.T) {
	t.Parallel()
	sealKey := sealKeyNamed(t, "A")
	another := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p256Key(t))))
	tests := []struct {
		name     string
		mutate   func(*keys.State)
		answer   string
		fault    string
		want     []string
		sealPubs int
	}{
		{name: "a helper that answers a seal key", mutate: macFirst, answer: sealKey, sealPubs: 1},
		{name: "a helper that answers unknown command", mutate: macFirst, sealPubs: 1},
		{name: "a helper that fails seal-pub", mutate: macFirst, answer: sealKey, fault: signertest.FaultFail, sealPubs: 1,
			want: []string{"nothing was signed", "seal-pub"}},
		{name: "a helper that answers the point of its own admin key", mutate: macFirst, answer: signertest.Pub(), sealPubs: 1,
			want: []string{"nothing was signed", "can't give this device"}},
		{name: "a helper whose key is not the one that state.json records", answer: sealKey, want: []string{"not the key recorded for it"},
			mutate: func(s *keys.State) { macFirst(s); s.Keys[0].Pub = another }},
		{name: "a policy that names this device's read key by another device's label", answer: sealKey, sealPubs: 1,
			want: []string{"nothing was signed", `the signer helper of "mac"`, `the device "phone"`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, tc.fault, tc.mutate)
			w.helper.set(t, signertest.SealPubEnv, tc.answer)
			err := w.publish(t)
			if n := w.sealPubs(t); n != tc.sealPubs {
				t.Errorf("the helper was asked seal-pub %d times, want %d", n, tc.sealPubs)
			}
			if tc.want != nil {
				for _, want := range tc.want {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Errorf("publish = %v, want an error that says %q", err, want)
					}
				}
				if asked, s := w.asked(t), w.state(t); len(asked) != 0 || len(w.co.requests) != 0 || s.SealKey != "" {
					t.Errorf("the helper was asked to sign %v, the coordinator took %d requests, and state.json records the seal key %q; want nothing signed, sent or recorded", asked, len(w.co.requests), s.SealKey)
				}
				return
			}
			if err != nil {
				t.Fatalf("publish = %v", err)
			}
			if got, s := w.headSealKey(t), w.state(t); got != tc.answer || s.SealKey != tc.answer {
				t.Errorf("the first policy gives this device's read key the seal key %q, and state.json records %q; want the helper's answer %q in both", got, s.SealKey, tc.answer)
			}
		})
	}
}

// TestASavedFirstPairKeepsTheSealKeyItWasSignedWith holds that the helper's answer is recorded before the pair is signed, so
// a pair that could not be sent is sent again unchanged after the helper's key has moved.
func TestASavedFirstPairKeepsTheSealKeyItWasSignedWith(t *testing.T) {
	t.Parallel()
	before, after := sealKeyNamed(t, "A"), sealKeyNamed(t, "B")
	tests := []struct {
		name    string
		fail    func(t *testing.T, w *world)
		resume  func(t *testing.T, w *world)
		want    string
		resends bool
	}{
		{"a pair that could not be sent is sent again as it was signed",
			func(_ *testing.T, w *world) { w.co.downPublish.Store(true) }, func(_ *testing.T, w *world) { w.co.downPublish.Store(false) }, before, true},
		{"a first policy that the owner declined asks the helper again",
			func(t *testing.T, w *world) { w.helper.withoutBatches(t); w.admin.In = strings.NewReader("n\n") },
			func(t *testing.T, w *world) {
				w.helper.set(t, signertest.FaultEnv, "")
				w.admin.In = strings.NewReader("y\n")
			}, after, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", macFirst)
			w.helper.set(t, signertest.SealPubEnv, before)
			tc.fail(t, w)
			if err := w.publish(t); err == nil {
				t.Fatal("the first run succeeded, want it to end before the policy is accepted")
			}
			w.helper.set(t, signertest.SealPubEnv, after)
			tc.resume(t, w)
			asked := w.sealPubs(t)
			if err := w.publish(t); err != nil {
				t.Fatalf("the second run: %v", err)
			}
			if resent := w.sealPubs(t) == asked; resent != tc.resends {
				t.Errorf("the second run asked seal-pub = %t, want %t", !resent, !tc.resends)
			}
			if got, s := w.headSealKey(t), w.state(t); got != tc.want || s.SealKey != tc.want {
				t.Errorf("the accepted policy gives this device's read key %q, and state.json records %q; want %q", got, s.SealKey, tc.want)
			}
		})
	}
}

func TestAPlainPublishGivesAHelperDeviceTheSealKeyItAnswers(t *testing.T) {
	t.Parallel()
	a, b := sealKeyNamed(t, "A"), sealKeyNamed(t, "B")
	helperHead := func(first string) func(t *testing.T) *world {
		return func(t *testing.T) *world { return helperWorld(t, first) }
	}
	helperHeadAtTwo := func(first string) func(t *testing.T) *world {
		return func(t *testing.T) *world { return helperWorld(t, first).raisedToTwo(t) }
	}
	tests := []struct {
		name     string
		world    func(t *testing.T) *world
		prepare  func(t *testing.T, w *world)
		answer   string
		says     string
		never    string
		head     string
		sealPubs int
	}{
		{name: "a head with no seal key", world: helperHead(""), answer: b, head: b, sealPubs: 1},
		{name: "a head with another seal key", world: helperHead(a), answer: b, head: b, sealPubs: 1},
		{name: "a head with the helper's seal key", world: helperHead(a), answer: a, says: "Nothing to publish", sealPubs: 1},
		{name: "a helper that answers unknown command", world: helperHead(a), says: "Nothing to publish", sealPubs: 1},
		{name: "a head with no seal key whose admin threshold is 2", world: helperHeadAtTwo(""), answer: b, says: keys.HelperQuorumAdvice},
		{name: "a head with a seal key whose admin threshold is 2", world: helperHeadAtTwo(a), answer: b, says: "Nothing to publish", never: "seal key"},
		{name: "a file with another change", world: helperHead(a), answer: b, says: "Signing this policy, which is version 2",
			prepare: func(t *testing.T, w *world) { w.writePolicy(t, changedFile) }},
		{name: "a device whose seal key this CLI holds", world: func(t *testing.T) *world { return publishedWorld(t) }, says: "Nothing to publish",
			prepare: func(t *testing.T, w *world) {
				signWithKeyFile(t, w)
				if err := w.publish(t); err != nil {
					t.Fatalf("the publish that adds this CLI's seal key: %v", err)
				}
				w.setState(t, func(s *keys.State) { s.SealKey = b })
				w.admin.In = strings.NewReader("n\n")
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			was := w.headSealKey(t)
			w.helper.set(t, signertest.SealPubEnv, tc.answer)
			w.out.Reset()
			asked := w.sealPubs(t)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v", err)
			}
			if n := w.sealPubs(t) - asked; n != tc.sealPubs {
				t.Errorf("the publish asked seal-pub %d times, want %d", n, tc.sealPubs)
			}
			if !strings.Contains(w.out.String(), tc.says) || (tc.never != "" && strings.Contains(w.out.String(), tc.never)) {
				t.Errorf("the owner was shown %q, want it to say %q and not %q", w.out.String(), tc.says, tc.never)
			}
			if want := cmp.Or(tc.head, was); w.headSealKey(t) != want {
				t.Errorf("the head gives this device's read key %q, want %q", w.headSealKey(t), want)
			}
		})
	}
}
