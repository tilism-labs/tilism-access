package keys

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func publishedWithBothKeys(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, "", presence)
	w.withBothKeys(t)
	w.setState(t, func(s *State) { s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:head", Threshold: 1} })
	return w
}

func TestCheckAllKeysRefusesOnlyAThresholdThatNeedsEveryKeyOfTwoOrMore(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name             string
		threshold, count int
		want             error
	}{
		{"1 of 1 keys", 1, 1, nil},
		{"1 of 2 keys", 1, 2, nil},
		{"2 of 2 keys", 2, 2, ErrAllKeys},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := CheckAllKeys(tc.threshold, tc.count); !errors.Is(err, tc.want) {
				t.Errorf("CheckAllKeys(%d, %d) = %v, want %v", tc.threshold, tc.count, err, tc.want)
			}
		})
	}
}

func TestKeyChangesRefuseAndLeaveTheStateAlone(t *testing.T) {
	pubFile, _ := newPubFile(t)
	pending := func(t *testing.T, w *world) {
		writeFile(t, filepath.Join(w.paths.Owner, localstate.PendingPublishFile), "{}\n")
	}
	tests := []struct {
		name     string
		prepare  func(t *testing.T, w *world)
		run      func(a Admin) error
		wantText string
	}{
		{"key add while a signed pair waits", pending, func(a Admin) error { return a.Add(t.Context(), "phone", pubFile) }, "a signed policy waits"},
		{"key require while a signed pair waits", pending, func(a Admin) error { return a.Require(2) }, "a signed policy waits"},
		{"key require before the first policy", func(t *testing.T, w *world) {
			w.setState(t, func(s *State) { s.Published, s.Head = false, nil })
		}, func(a Admin) error { return a.Require(2) }, "Run tilism publish first"},
		{"a threshold of 0", nil, func(a Admin) error { return a.Require(0) }, "a key change can't need 0 of your 2 admin keys"},
		{"a raise of a head's threshold over 1, which needs the head's threshold of signatures", func(t *testing.T, w *world) {
			w.setState(t, func(s *State) { s.Head.Threshold = 2 })
			tablet, _ := newPubFile(t)
			for label, file := range map[string]string{"phone": pubFile, "tablet": tablet} {
				if err := w.admin.Add(t.Context(), label, file); err != nil {
					t.Fatal(err)
				}
			}
		}, func(a Admin) error { return a.Require(3) }, "changing the admin threshold needs 2 of your admin keys to sign it"},
		{"a threshold over the number of admin keys", nil, func(a Admin) error { return a.Require(3) }, "a key change can't need 3 of your 2 admin keys"},
		{"a threshold that needs every admin key, 2 published and 1 staged", func(t *testing.T, w *world) {
			if err := w.admin.Add(t.Context(), "phone", pubFile); err != nil {
				t.Fatal(err)
			}
		}, func(a Admin) error { return a.Require(3) }, ErrAllKeys.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := publishedWithBothKeys(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			before := w.ownerState(t)
			if err := tc.run(w.admin); err == nil || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("the command = %v, want an error saying %q", err, tc.wantText)
			}
			if after := w.ownerState(t); !reflect.DeepEqual(after, before) {
				t.Errorf("a refusal changed the state from %+v to %+v", before, after)
			}
		})
	}
}

func TestSigningGateNeverTakesAStagedKey(t *testing.T) {
	w := publishedWithBothKeys(t)
	w.setState(t, func(s *State) { s.Keys[0].Staged = true })
	g, err := w.admin.SigningGate(t.Context(), w.ownerState(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ssh.FingerprintSHA256(g.PublicKey()), ssh.FingerprintSHA256(w.backup.PublicKey()); got != want {
		t.Errorf("the gate signs with %s, want the published key %s", got, want)
	}
}

func TestKeyRequireCountsTheStagedKeysAndChangesNothingElse(t *testing.T) {
	w := publishedWithBothKeys(t)
	file, _ := newPubFile(t)
	if err := w.admin.Add(t.Context(), "phone", file); err != nil {
		t.Fatal(err)
	}
	before := w.ownerState(t)
	if err := w.admin.Require(2); err != nil {
		t.Fatal(err)
	}
	want := before
	want.Require = 2
	if after := w.ownerState(t); !reflect.DeepEqual(after, want) {
		t.Errorf("the state after key require 2 is %+v, want %+v", after, want)
	}
}

func TestKeyRequireSaysBeforeItSavesThatAChangeOfTheThresholdWaitsForTheRecoveryKey(t *testing.T) {
	w := newWorld(t, "", presence)
	w.saveWithReadKey(t, []Key{skKey(w), recoveryKeyOf(w)})
	w.setState(t, func(s *State) { s.Published, s.Head = true, &Head{Version: 1, Hash: "sha256:head", Threshold: 1} })
	file, _ := newPubFile(t)
	if err := w.admin.Add(t.Context(), "phone", file); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.Require(2); err != nil {
		t.Fatal(err)
	}
	told := w.out.String()
	warning := strings.Index(told, "needs your recovery key "+recoveryLabels[0]+" to sign it as well")
	if warning < 0 || !strings.Contains(told, "until you run tilism key require 1, which takes the change back") || warning > strings.Index(told, "Your next publish asks for 2") {
		t.Errorf("key require told the owner %q, want the warning about the recovery key with the command that takes the change back, before it says the threshold is saved", told)
	}
}

func TestAcceptedClearsOnlyWhatTheAcceptedPolicyCarries(t *testing.T) {
	_, first := newPubFile(t)
	_, second := newPubFile(t)
	tests := []struct {
		name       string
		staged     []string
		require    uint64
		carried    []policydoc.AdminKey
		threshold  uint64
		wantStaged []string
		wantReq    uint64
	}{
		{"a staged key that the policy holds and the threshold it carries", []string{"a"}, 2, []policydoc.AdminKey{{Key: first, Label: "a"}}, 2, nil, 0},
		{"a key staged after the signing and a threshold asked for after it", []string{"a", "b"}, 3, []policydoc.AdminKey{{Key: first, Label: "a"}}, 2, []string{"b"}, 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lines := map[string]string{"a": first, "b": second}
			s := State{Published: true, Require: tc.require}
			for _, label := range tc.staged {
				s.Keys = append(s.Keys, Key{Label: label, Pub: lines[label], Staged: true})
			}
			doc := policydoc.Doc{Version: 2, AdminKeys: policydoc.NewList(tc.carried...), AdminThreshold: tc.threshold}
			s.Accepted(doc, []byte("the policy"))
			var staged []string
			for _, k := range s.Keys {
				if k.Staged {
					staged = append(staged, k.Label)
				}
			}
			if !reflect.DeepEqual(staged, tc.wantStaged) || s.Require != tc.wantReq {
				t.Errorf("after the accept, the staged keys are %v and the asked threshold is %d, want %v and %d", staged, s.Require, tc.wantStaged, tc.wantReq)
			}
		})
	}
}
