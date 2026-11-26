package publish

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (w *world) storeFile() string {
	return filepath.Join(w.paths.Owner, localstate.PendingPublishFile)
}

func (w *world) keptChange(t *testing.T) changes.Change {
	t.Helper()
	kept, err := changes.Read(t.Context(), w.storeFile())
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

func thresholdTwoWorld(t *testing.T) *world {
	t.Helper()
	return publishedWorld(t).raisedToTwo(t)
}

func (w *world) raisedToTwo(t *testing.T) *world {
	t.Helper()
	w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2; withoutAdmin(d, "backup-2") })
	w.follow(t)
	w.admin.In = strings.NewReader("y\n")
	return w
}

func breakGlassFile(t *testing.T) string {
	t.Helper()
	return "hosts: {}\nbreak_glass: [" + emergencyKey(t) + "]\n"
}

func (w *world) keepAWaitingChange(t *testing.T) {
	t.Helper()
	w.writePolicy(t, breakGlassFile(t))
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the change that needs 2 keys: publish = %v, want %v", err, ErrChangeWaits)
	}
	w.admin.In = strings.NewReader("y\n")
}

func signatureCounts(c changes.Change) []int {
	counts := []int{len(c.Pair.GetPolicy().GetSigs()), len(c.Pair.GetKeylist().GetSigs())}
	for _, g := range c.Grants {
		counts = append(counts, len(g.Request.GetGrants().GetSigs()))
	}
	return counts
}

func TestAPublishThatNeedsMoreKeysThanItSignsWithIsKeptAndSendsNothing(t *testing.T) {
	t.Parallel()
	needsAKey := []string{"needs 1 more of your admin keys", "needs 2 of your admin keys, and this device signs 1 now"}
	tests := []struct {
		name    string
		setup   func(t *testing.T) (w *world, file string)
		servers []string
		told    []string
	}{
		{"documents that need the head's threshold and a policy that needs 1", func(t *testing.T) (*world, string) {
			w, _ := serverWorld(t, "")
			w.writePolicy(t, "hosts: {}\n")
			w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2; withoutAdmin(d, "backup-2") })
			w.follow(t)
			return w, serversFile
		}, []string{"web1", "web2"}, needsAKey},
		{"a policy that needs the head's threshold and no server", func(t *testing.T) (*world, string) {
			return thresholdTwoWorld(t), breakGlassFile(t)
		}, nil, needsAKey},
		{"a raise of the threshold that no recovery key signed", func(t *testing.T) (*world, string) {
			w := publishedWorld(t)
			w.setState(t, func(s *keys.State) { s.Require = 2 })
			return w, changedFile
		}, nil, []string{"needs your recovery key backup-1 or backup-2 to sign it as well", "No command adds that key's signature to a kept change yet", "and then run tilism key require 1"}},
		{"a lowering of the threshold that also lacks admin keys", func(t *testing.T) (*world, string) {
			w := thresholdTwoWorld(t)
			w.setState(t, func(s *keys.State) { s.Require = 1 })
			return w, changedFile
		}, nil, append([]string{"and then run tilism key require 2 to take back the change of the threshold"}, needsAKey...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, file := tc.setup(t)
			w.writePolicy(t, file)
			w.admin.In = strings.NewReader("y\n")
			before, asked, requests := w.state(t), w.asked(t), len(w.co.requests)
			err := w.publish(t)
			if !errors.Is(err, ErrChangeWaits) {
				t.Fatalf("publish = %v, want %v", err, ErrChangeWaits)
			}
			kept := w.keptChange(t)
			if !strings.Contains(err.Error(), kept.ID()) {
				t.Errorf("the error is %q, want it to name the change %s", err, kept.ID())
			}
			told := w.out.String()
			for _, s := range append([]string{kept.ID(), "nothing was sent", "tilism change cancel " + kept.ID()}, tc.told...) {
				if !strings.Contains(told, s) {
					t.Errorf("the owner was told %q, want it to say %q", told, s)
				}
			}
			var servers []string
			for _, g := range kept.Grants {
				servers = append(servers, g.Server)
			}
			counts := signatureCounts(kept)
			for _, n := range counts {
				if n != 1 {
					t.Errorf("the kept change has the signature counts %v, want 1 on each of its documents", counts)
					break
				}
			}
			after := w.asked(t)
			switch {
			case !slices.Equal(servers, tc.servers):
				t.Errorf("the kept change holds the grants documents of %v, want %v", servers, tc.servers)
			case len(w.co.requests) != requests || len(w.co.grants) != 0:
				t.Errorf("the coordinator took %d policies and %d documents, want %d and 0", len(w.co.requests), len(w.co.grants), requests)
			case !slices.Equal(after[:len(asked)], asked) || after[len(after)-1] != "sign-publish":
				t.Errorf("the helper was asked %v after %v, want 1 more approval, which ends with sign-publish", after, asked)
			case !reflect.DeepEqual(w.state(t), before):
				t.Error("a change that waits changed the owner state")
			}
		})
	}
}

func TestASecondChangeIsNeverCompiledWhileOneWaits(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	w.keepAWaitingChange(t)
	kept, asked, requests := w.keptChange(t), w.asked(t), len(w.co.requests)
	bytesBefore, err := os.ReadFile(w.storeFile())
	if err != nil {
		t.Fatal(err)
	}
	w.writePolicy(t, changedFile)
	err = w.publish(t)
	if !errors.Is(err, ErrChangeWaits) || !strings.Contains(err.Error(), kept.ID()) {
		t.Fatalf("publish = %v, want %v naming %s", err, ErrChangeWaits, kept.ID())
	}
	if bytesAfter, readErr := os.ReadFile(w.storeFile()); readErr != nil || !bytes.Equal(bytesAfter, bytesBefore) {
		t.Errorf("the kept change is %q (%v), want it as it was", bytesAfter, readErr)
	}
	if !slices.Equal(w.asked(t), asked) || len(w.co.requests) != requests {
		t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and %d", w.asked(t), len(w.co.requests), asked, requests)
	}
}

func TestAChangeThatAnotherKeySignedIsHeldAndNeverSent(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	doc := w.headDoc(t)
	doc.Previous, doc.Version, doc.Expires = policydoc.Hash(w.co.head.GetObject()), doc.Version+1, doc.Expires+1
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(ns string, msg []byte) [][]byte {
		sig, err := sshsig.Sign(w.phone, ns, msg)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{sig}
	}
	foreign := changes.Change{Pair: &ownerv1.PublishPolicyRequest{
		Policy:  &commonv1.Entry{Object: raw, Sigs: sign(policydoc.Namespace, raw)},
		Keylist: &commonv1.Entry{Object: list, Sigs: sign(policydoc.KeyListNamespace, list)},
	}}
	file, err := changes.Encode(t.Context(), foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.storeFile(), file, 0o600); err != nil {
		t.Fatal(err)
	}
	asked, requests := w.asked(t), len(w.co.requests)
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) || !strings.Contains(err.Error(), foreign.ID()) {
		t.Fatalf("publish = %v, want %v naming %s", err, ErrChangeWaits, foreign.ID())
	}
	if !strings.Contains(w.out.String(), "tilism approve "+foreign.ID()) {
		t.Errorf("the owner was told %q, want it to name tilism approve %s", w.out.String(), foreign.ID())
	}
	if !slices.Equal(w.asked(t), asked) || len(w.co.requests) != requests {
		t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and %d", w.asked(t), len(w.co.requests), asked, requests)
	}
}

func TestARetryOfAKeptChangeNamesTheServerThatHasNoDocumentInIt(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	w.reissueHeld(t, p256Signer(t), func(*bundle.Grants) {})
	w.admin.In = strings.NewReader("y\n")
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("the publish against a coordinator that refuses to take a policy succeeded")
	}
	if kept := w.keptChange(t); len(kept.Grants) != 1 || kept.Grants[0].Server != "web2" {
		t.Fatalf("the kept change holds %+v, want the document of web2 alone", kept.Grants)
	}
	w.co.downPublish.Store(false)
	w.out.Reset()
	policies, documents := len(w.co.requests), len(w.co.grants)
	err := w.publish(t)
	if err == nil || !strings.Contains(err.Error(), "1 of its servers got no grants document") || !strings.Contains(w.out.String(), "web1") {
		t.Fatalf("the retry = %v with the output %q, want an error that says 1 server got no document and an output that names web1", err, w.out)
	}
	if got := slices.Sorted(maps.Keys(w.sent(t, documents))); len(w.co.requests) != policies+1 || !slices.Equal(got, []string{"web2"}) {
		t.Errorf("the coordinator took %d policies and the documents of %v, want 1 policy and the document of web2", len(w.co.requests)-policies, got)
	}
}

type hookedReader struct {
	r  io.Reader
	do func()
}

func (h hookedReader) Read(p []byte) (int, error) {
	h.do()
	return h.r.Read(p)
}

func TestAChangeThatCouldNotBeKeptIsNoWaitingChange(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	w.writePolicy(t, breakGlassFile(t))
	w.helper.withoutBatches(t)
	w.admin.In = hookedReader{strings.NewReader("y\n"), func() { _ = os.Mkdir(w.storeFile(), 0o700) }}
	requests := len(w.co.requests)
	err := w.publish(t)
	if err == nil || errors.Is(err, ErrChangeWaits) {
		t.Fatalf("publish = %v, want an error that is no %v", err, ErrChangeWaits)
	}
	if strings.Contains(w.out.String(), "Change c-") || len(w.co.requests) != requests {
		t.Errorf("the owner was told %q and the coordinator took %d requests, want no word of a change and %d", w.out.String(), len(w.co.requests), requests)
	}
}

func TestAChangeOverTheCapIsKeptWithoutItsDocumentsAndNeverRefused(t *testing.T) {
	t.Parallel()
	t.Run("a change that this device sends alone is published whole", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		p := w.publisher()
		p.maxChangeOverride = 1
		if _, err := p.PublishWithHashes(t.Context()); err != nil {
			t.Fatalf("publish = %v, want the policy and its 2 documents published", err)
		}
		if _, statErr := os.Stat(w.storeFile()); !errors.Is(statErr, os.ErrNotExist) || len(w.co.grants) != 2 || !strings.Contains(w.out.String(), "too large to keep") {
			t.Errorf("the store is %v and the coordinator took %d documents, and the owner was told %q, want no store, 2 documents and a word that they are too large to keep", statErr, len(w.co.grants), w.out)
		}
	})
	t.Run("the failed upload of such a change keeps the pair alone, and its retry names the cap as a reason", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		p := w.publisher()
		p.maxChangeOverride = 1
		w.co.downPublish.Store(true)
		if _, err := p.PublishWithHashes(t.Context()); err == nil {
			t.Fatal("the publish against a coordinator that refuses to take a policy succeeded")
		}
		if kept := w.keptChange(t); len(kept.Grants) != 0 {
			t.Fatalf("the kept change holds the documents of %d servers, want none", len(kept.Grants))
		}
		w.co.downPublish.Store(false)
		w.out.Reset()
		policies := len(w.co.requests)
		_, err := p.PublishWithHashes(t.Context())
		if err == nil || !strings.Contains(err.Error(), "2 of its servers got no grants document") || len(w.co.requests) != policies+1 || len(w.co.grants) != 0 {
			t.Fatalf("the retry = %v, with %d more policies and %d documents, want the policy sent alone and an error that says 2 servers got no document", err, len(w.co.requests)-policies, len(w.co.grants))
		}
		for _, server := range []string{"web1", "web2"} {
			if !strings.Contains(w.out.String(), "no grants document for "+server+", because that run could not follow its chain, or the helper declined the documents, or the documents were too large to keep") {
				t.Errorf("the owner was told %q, want the reasons for %s, which name the cap", w.out, server)
			}
		}
	})
	t.Run("a change that waits for more keys is kept, and the key is asked", func(t *testing.T) {
		t.Parallel()
		w := thresholdTwoWorld(t)
		w.writePolicy(t, breakGlassFile(t))
		asked := w.asked(t)
		p := w.publisher()
		p.maxChangeOverride = 1
		err := p.Publish(t.Context())
		if !errors.Is(err, ErrChangeWaits) {
			t.Fatalf("publish = %v, want %v, because a cap never blocks a change", err, ErrChangeWaits)
		}
		if kept := w.keptChange(t); len(kept.Grants) != 0 || len(w.asked(t)) != len(asked)+1 {
			t.Errorf("the kept change holds %d documents and the helper was asked %v after %v, want a change of the pair alone and 1 more approval", len(kept.Grants), w.asked(t), asked)
		}
	})
	t.Run("a removal whose documents need more keys than this device signs with goes out without them", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		if err := w.publish(t); err != nil {
			t.Fatalf("the publish of the 2 servers: %v", err)
		}
		w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2; withoutAdmin(d, "backup-2") })
		w.writePolicy(t, "hosts: {web1: {}}\nroutine_sync_hours: 24\n")
		w.out.Reset()
		w.helper.withoutBatches(t)
		var shown string
		w.admin.In = hookedReader{strings.NewReader("y\n"), func() {
			if shown == "" {
				shown = w.out.String()
			}
		}}
		p := w.publisher()
		p.maxChangeOverride, p.removing = 1, "web2"
		policies, documents := len(w.co.requests), len(w.co.grants)
		_, err := p.PublishWithHashes(t.Context())
		if err == nil || errors.Is(err, ErrChangeWaits) || !strings.Contains(err.Error(), "1 of its servers got no grants document") {
			t.Fatalf("publish = %v, want the policy published and an error that says 1 server got no document", err)
		}
		for _, want := range []string{"The policy is sent at once", "no server gets a grants document with it"} {
			if !strings.Contains(shown, want) {
				t.Errorf("the owner was shown %q before the answer, want it to say %q", shown, want)
			}
		}
		if strings.Contains(shown, "nothing is sent until the others have signed it") {
			t.Errorf("the owner was shown %q before the answer, which says that nothing is sent, and the policy is sent", shown)
		}
		if _, statErr := os.Stat(w.storeFile()); !errors.Is(statErr, os.ErrNotExist) || len(w.co.requests) != policies+1 || len(w.co.grants) != documents {
			t.Errorf("the store is %v, and the coordinator took %d policies and %d documents more, want no store, 1 policy and no document", statErr, len(w.co.requests)-policies, len(w.co.grants)-documents)
		}
		if !strings.Contains(w.out.String(), "no grants document was made for web1, because") || !strings.Contains(w.out.String(), "so they can't go out while they need more keys; revoke for anything urgent") {
			t.Errorf("the owner was told %q, want the cap as the reason that web1 has no document, and a revocation for anything urgent", w.out)
		}
	})
}

func TestAPolicyThatKeepsTheHeadsAllKeysThresholdPublishesWithAWarning(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.phonePublishes(t, func(d *policydoc.Doc) {
		withoutAdmin(d, "backup-1")
		withoutAdmin(d, "backup-2")
		d.AdminThreshold = 2
	})
	w.follow(t)
	w.admin.In = strings.NewReader("y\n")
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil {
		t.Fatalf("publish = %v, want the policy published", err)
	}
	if got := strings.Count(w.out.String(), "Warning: "+keys.ErrAllKeys.Error()); got != 1 || w.headDoc(t).Version != 3 {
		t.Errorf("the owner was warned %d times and the head is version %d, want 1 warning and version 3", got, w.headDoc(t).Version)
	}
}

func TestAOneKeyPolicyIsStillPublished(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.phonePublishes(t, func(d *policydoc.Doc) {
		withoutAdmin(d, "phone")
		withoutAdmin(d, "backup-1")
		withoutAdmin(d, "backup-2")
		var reads []policydoc.ReadKey
		for _, k := range d.ReadKeys.All() {
			k.Device = "mac"
			reads = append(reads, k)
		}
		d.ReadKeys = policydoc.NewList(reads...)
	})
	w.follow(t)
	w.admin.In = strings.NewReader("y\n")
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil || w.headDoc(t).Version != 3 {
		t.Fatalf("publish = %v with the head at version %d, want the policy published as version 3", err, w.headDoc(t).Version)
	}
	if strings.Contains(w.out.String(), "Warning: ") {
		t.Errorf("the owner was warned about a threshold of 1 of 1 keys:\n%s\nwant no warning, because 1 key is no lock-out", w.out)
	}
}

func (w *world) rewriteStore(t *testing.T, old, replacement string) {
	t.Helper()
	raw, err := os.ReadFile(w.storeFile())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(old)) {
		t.Fatalf("the kept change has no %q", old)
	}
	if err := os.WriteFile(w.storeFile(), bytes.Replace(raw, []byte(old), []byte(replacement), 1), 0o600); err != nil { //nolint:gosec // G703: a fixed name in the test's owner state directory
		t.Fatal(err)
	}
}

func (w *world) relabelFirstGrants(t *testing.T) {
	t.Helper()
	kept := w.keptChange(t)
	kept.Grants[0].Server = "web9"
	raw, err := changes.Encode(t.Context(), kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.storeFile(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
