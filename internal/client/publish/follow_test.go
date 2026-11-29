package publish

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func newKeyLine(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p256Key(t))))
}

func keyLabels(s keys.State) []string {
	var out []string
	for _, k := range s.Keys {
		out = append(out, k.Label)
	}
	return out
}

func adminKeys(d policydoc.Doc) []policydoc.AdminKey {
	var out []policydoc.AdminKey
	for _, k := range d.AdminKeys.All() {
		out = append(out, k)
	}
	return out
}

func adminLabels(d policydoc.Doc) []string {
	var out []string
	for _, k := range adminKeys(d) {
		out = append(out, k.Label+"/"+k.Kind)
	}
	slices.Sort(out)
	return out
}

func withoutAdmin(d *policydoc.Doc, label string) {
	d.AdminKeys = policydoc.NewList(slices.DeleteFunc(adminKeys(*d), func(k policydoc.AdminKey) bool { return k.Label == label })...)
}

func (w *world) stageKey(t *testing.T, label string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), label+".pub")
	if err := os.WriteFile(file, ssh.MarshalAuthorizedKey(p256Key(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.admin.Add(t.Context(), label, file); err != nil {
		t.Fatalf("staging %s: %v", label, err)
	}
}

func TestTheNextPolicyHoldsTheAdminKeysThatTheHeadHolds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		staged     bool
		edit       func(d *policydoc.Doc, tablet string)
		wantKeys   []string
		wantNeed   int
		stateHolds string
		stateLacks string
	}{
		{name: "a key that another device added, with a kind that this device would not give it", edit: func(d *policydoc.Doc, tablet string) {
			d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: tablet, Label: "tablet", Kind: "software"})...)
			d.AdminThreshold = 2
		}, wantKeys: []string{"backup-1/recovery", "backup-2/recovery", "mac/software", "phone/device", "spare/device", "tablet/software"}, wantNeed: 1, stateHolds: "tablet"},
		{name: "a key that another device removed", edit: func(d *policydoc.Doc, _ string) { withoutAdmin(d, "spare") },
			wantKeys: []string{"backup-1/recovery", "backup-2/recovery", "mac/software", "phone/device"}, wantNeed: 1, stateLacks: "spare"},
		{name: "a key that only this device holds", staged: true, edit: func(d *policydoc.Doc, _ string) { d.Expires++ },
			wantKeys: []string{"backup-1/recovery", "backup-2/recovery", "mac/software", "phone/device", "spare/device", "staged/device"}, wantNeed: 1, stateHolds: "staged"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spare := keys.Key{Label: "spare", Pub: newKeyLine(t), Storage: "device", Kind: "device"}
			w := newWorld(t, "", func(s *keys.State) { s.Keys = append(s.Keys, spare) })
			if err := w.publish(t); err != nil {
				t.Fatalf("the first publish: %v", err)
			}
			w.admin.In = strings.NewReader("y\n")
			if tc.staged {
				w.stageKey(t, "staged")
			}
			head := w.phonePublishes(t, func(d *policydoc.Doc) { tc.edit(d, newKeyLine(t)) })
			w.writePolicy(t, changedFile)
			if err := w.publish(t); err != nil {
				t.Fatalf("the publish after the other device's: %v", err)
			}
			draft, err := policydoc.ParseDraft(w.co.requests[1].GetPolicy().GetObject())
			if err != nil {
				t.Fatal(err)
			}
			next := draft.DraftDoc()
			if got := adminLabels(next); !slices.Equal(got, tc.wantKeys) {
				t.Errorf("the next policy holds the admin keys %v, want %v", got, tc.wantKeys)
			}
			if need := policydoc.Need(head, next); need != tc.wantNeed {
				t.Errorf("the next policy needs %d signatures, want %d", need, tc.wantNeed)
			}
			if got := keyLabels(w.state(t)); (tc.stateHolds != "" && !slices.Contains(got, tc.stateHolds)) || (tc.stateLacks != "" && slices.Contains(got, tc.stateLacks)) {
				t.Errorf("the owner state holds %v, want %q held and %q not", got, tc.stateHolds, tc.stateLacks)
			}
		})
	}
}

func (w *world) forkHead(t *testing.T) {
	t.Helper()
	fork := w.headDoc(t)
	fork.Expires++
	raw, err := policydoc.Encode(&fork)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(w.phone, policydoc.Namespace, raw)
	if err != nil {
		t.Fatal(err)
	}
	w.co.put(fork.Version, &commonv1.Entry{Object: raw, Sigs: [][]byte{sig}})
}

func (w *world) publishSecond(t *testing.T) {
	t.Helper()
	record := w.followerRecord(t)
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil {
		t.Fatalf("the second publish: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	w.putFollowerRecord(t, record)
}

func (w *world) putFollowerRecord(t *testing.T, record []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.FollowerFile), record, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) dropFollowerRecord(t *testing.T) {
	t.Helper()
	if err := os.Remove(filepath.Join(w.paths.Owner, localstate.FollowerFile)); err != nil {
		t.Fatal(err)
	}
}

func (w *world) signedPair(t *testing.T, doc policydoc.Doc) *ownerv1.PublishPolicyRequest {
	t.Helper()
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: raw, Sigs: [][]byte{w.sign(t, policydoc.Namespace, raw)}},
		Keylist: &commonv1.Entry{Object: list, Sigs: [][]byte{w.sign(t, policydoc.KeyListNamespace, list)}},
	}
}

func TestASavedPairSignedByAKeyOutsideTheChainIsRefused(t *testing.T) {
	t.Parallel()
	t.Run("adopt", func(t *testing.T) {
		t.Parallel()
		w := publishedWorld(t)
		first := w.headDoc(t)
		doc := w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		w.keepPair(t, w.signedPair(t, doc))
		head, err := parseSigned(t.Context(), w.verifier, policydoc.NamespaceKeys(first), w.co.head)
		if err != nil {
			t.Fatalf("the phone's version 2 is not a version that follows the first: %v", err)
		}
		adopted, err := Publisher{Admin: w.admin, Verifier: w.verifier}.adopt(t.Context(), w.paths, head, "the hash of an earlier head", false)
		if adopted || !errors.Is(err, sshsig.ErrUntrustedKey) {
			t.Errorf("adopt = %v, %v, want a refusal wrapping %v", adopted, err, sshsig.ErrUntrustedKey)
		}
		if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); err != nil {
			t.Errorf("the refused pair is gone: %v", err)
		}
	})
	t.Run("checkSavedNext", func(t *testing.T) {
		t.Parallel()
		w := publishedWorld(t)
		followed := w.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "mac") })
		head, err := parseSigned(t.Context(), w.verifier, policydoc.NamespaceKeys(w.headDoc(t)), w.co.head)
		if err != nil {
			t.Fatal(err)
		}
		next := followed
		next.Previous, next.Version = head.Hash(), next.Version+1
		req := w.signedPair(t, next)
		read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, w.state(t))
		if err != nil {
			t.Fatal(err)
		}
		err = Publisher{Admin: w.admin, Verifier: w.verifier}.checkSavedNext(t.Context(), w.paths, w.co.service, req, w.state(t), read.Read, head, nil)
		if !errors.Is(err, sshsig.ErrUntrustedKey) {
			t.Errorf("checkSavedNext = %v, want a refusal wrapping %v", err, sshsig.ErrUntrustedKey)
		}
	})
}

func TestAFollowThatACrashCutShortIsRepairedByTheNextRun(t *testing.T) {
	t.Parallel()
	spare := keys.Key{Label: "spare", Pub: newKeyLine(t), Storage: "device", Kind: "device"}
	w := newWorld(t, "", func(s *keys.State) { s.Keys = append(s.Keys, spare) })
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	w.follow(t)
	w.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "spare") })
	w.followerAdvancesAlone(t)
	if got := keyLabels(w.state(t)); !slices.Contains(got, "spare") {
		t.Fatalf("the owner state holds %v, want the spare key that the crash left in it", got)
	}
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil {
		t.Fatalf("the run after the crash: %v", err)
	}
	draft, err := policydoc.ParseDraft(w.co.requests[1].GetPolicy().GetObject())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := adminLabels(draft.DraftDoc()), []string{"backup-1/recovery", "backup-2/recovery", "mac/software", "phone/device"}; !slices.Equal(got, want) {
		t.Errorf("the policy after the crash holds the admin keys %v, want %v", got, want)
	}
	if got := keyLabels(w.state(t)); slices.Contains(got, "spare") {
		t.Errorf("the owner state holds %v after the run that followed the head, want no spare key", got)
	}
}

func (w *world) followerAdvancesAlone(t *testing.T) {
	t.Helper()
	s := w.state(t)
	read, err := w.admin.OpenReadKey(t.Context(), w.paths.Owner, s)
	if err != nil {
		t.Fatal(err)
	}
	f, err := policydoc.NewFollower(t.Context(), w.verifier, fetcher(w.co.service, s.Tenant, read.Read), followerstore.New(filepath.Join(w.paths.Owner, localstate.FollowerFile)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Advance(t.Context(), w.admin.Now()); err != nil {
		t.Fatal(err)
	}
}

type refusingVerifier struct{}

func (refusingVerifier) VerifyAll(context.Context, []ssh.PublicKey, string, []byte, [][]byte, int) (sshsig.Verified, error) {
	return sshsig.Verified{}, sshsig.ErrUntrustedKey
}

func TestStoredHeadReadsTheRecordAsItIsAndNothingElse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		prepare  func(t *testing.T, w *world)
		verifier sigdoc.Verifier
		version  uint64
		is       error
	}{
		{name: "the head that the follower stored", prepare: storeVersion2, version: 2},
		{name: "a device that stored no head", prepare: func(t *testing.T, w *world) { w.dropFollowerRecord(t) }, is: ErrNoStoredHead},
		{name: "a record that is damaged", prepare: func(t *testing.T, w *world) {
			if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.FollowerFile), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, is: followerstore.ErrDamaged},
		{name: "a head that has ended", prepare: func(t *testing.T, w *world) {
			storeVersion2(t, w)
			w.later(400 * 24 * time.Hour)
		}, is: policydoc.ErrExpired},
		{name: "a head whose signature no longer verifies", prepare: storeVersion2, verifier: refusingVerifier{}, is: sshsig.ErrUntrustedKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			before := w.followerRecord(t)
			verifier := cmp.Or[sigdoc.Verifier](tc.verifier, w.verifier)
			head, err := Publisher{Admin: w.admin, Verifier: verifier}.StoredHead(t.Context(), w.paths)
			if tc.is != nil {
				if !errors.Is(err, tc.is) {
					t.Errorf("StoredHead = %v, want an error that is %v", err, tc.is)
				}
			} else if err != nil || head.Doc().Version != tc.version {
				t.Errorf("StoredHead = version %d, %v, want version %d", head.Doc().Version, err, tc.version)
			}
			if after := w.followerRecord(t); !bytes.Equal(before, after) {
				t.Error("StoredHead changed the follower's record")
			}
		})
	}
}

func storeVersion2(t *testing.T, w *world) {
	t.Helper()
	w.follow(t)
	w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
	w.followerAdvancesAlone(t)
}
