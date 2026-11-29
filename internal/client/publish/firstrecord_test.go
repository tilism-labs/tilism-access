package publish

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

func TestAFirstPublishRecordsOnlyTheVersionOneThatThisDevicesKeysMade(t *testing.T) {
	t.Parallel()
	signedByPhone := func(edit func(*policydoc.Doc)) func(*testing.T, *world) {
		return func(t *testing.T, w *world) { w.serveFirst(w.resignedFirst(t, w.phone, edit)) }
	}
	tests := []struct {
		name     string
		held     bool
		prepare  func(t *testing.T, w *world)
		verifier bool
		want     []string
		notWant  []string
	}{
		{name: "a service that is unavailable", held: true, prepare: func(_ *testing.T, w *world) { w.co.getPolicyFailsAt.Store(1) },
			want: []string{"could not be asked for version 1"}},
		{name: "a read token that the service refuses names the anchor flags and no kept pair", prepare: func(_ *testing.T, w *world) {
			w.co.mu.Lock()
			defer w.co.mu.Unlock()
			w.co.anchorRead = nil
		}, want: []string{"refused the read token that signs the read of version 1", "this device's clock", "refused this device's read key", "anchor must name it",
			"tenant create again with these flags: --anchor-key '", "--anchor-read-key '", "--anchor-threshold 1. Nothing was signed"},
			notWant: []string{"kept in", "signed pair"}},
		{name: "a version 1 of another tenant that this device's key signed", held: true,
			prepare: signedByPhone(func(d *policydoc.Doc) { d.Tenant = otherTenant }), want: []string{"could not be checked", "the tenant"}},
		{name: "a version 1 that only a key that is not this device's signed", held: true, prepare: func(t *testing.T, w *world) {
			other, _ := ed25519Signer(t)
			w.serveFirst(w.resignedFirst(t, other, func(*policydoc.Doc) {}))
		}, want: []string{"could not be checked"}},
		{name: "a version 1 at an admin threshold of 2 that this device's key signed", held: true,
			prepare: signedByPhone(func(d *policydoc.Doc) { d.AdminThreshold = 2 }), want: []string{"could not be checked"}},
		{name: "a version 2 document that this device's key signed, served as version 1", held: true, prepare: func(t *testing.T, w *world) {
			// A version 2 must name the hash of the policy before it, or the encoder refuses it before the service can serve it.
			held := policydoc.Hash(w.co.stored[1].GetObject())
			signedByPhone(func(d *policydoc.Doc) { d.Version, d.Previous = 2, held })(t, w)
		}, want: []string{"could not be checked"}},
		{name: "a version 1 whose signatures cannot be checked to a verdict", held: true, verifier: true, want: []string{"could not be checked"}},
		{name: "a version 1 that has expired", held: true, prepare: func(_ *testing.T, w *world) { w.later(DefaultLife + time.Hour) },
			want: []string{"expired at", "no head"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			if tc.held {
				w = unrecordedWorld(t)
			}
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			files, asked, uploads, told := ownerFiles(t, w), w.asked(t), len(w.co.requests), w.out.Len()
			p := w.publisher()
			if tc.verifier {
				p.Verifier = noVerdict{p.Verifier, policydoc.Namespace}
			}
			err := p.Publish(t.Context())
			if err == nil {
				t.Fatal("publish succeeded, want exit 1")
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			for _, s := range tc.notWant {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it not to say %q", err, s)
				}
			}
			if ownerFiles(t, w) != files {
				t.Error("the run changed state.json, the pending file or the follower's record, or made one")
			}
			shown := strings.Contains(w.out.String()[told:], "The first policy")
			if len(w.co.requests) != uploads || !slices.Equal(w.asked(t), asked) || shown {
				t.Errorf("the service took %d policies and the helper was asked %v after %v, and the first policy was shown = %v, want none of them", len(w.co.requests)-uploads, w.asked(t), asked, shown)
			}
		})
	}
}

func TestAFirstPublishThatTheServiceHoldsIsRecordedAndTheNextPublishSigns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		storeFails bool
	}{
		{name: "a follower's record that is stored"},
		{name: "a follower's record that cannot be stored, which a directory in its place makes", storeFails: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := unrecordedWorld(t)
			record := filepath.Join(w.paths.Owner, localstate.FollowerFile)
			if tc.storeFails {
				if err := os.Mkdir(record, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			held := policydoc.Hash(w.co.stored[1].GetObject())
			asked, calls, uploads := w.asked(t), len(w.helperCalls(t)), len(w.co.requests)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish = %v, want the version 1 of the service recorded at exit 0", err)
			}
			s := w.state(t)
			if want := (keys.Head{Version: 1, Hash: held, Threshold: 1}); !s.Published || s.NewAccount || s.Head == nil || *s.Head != want {
				t.Errorf("state.json records published %v, new_account %v and the head %+v, want published, no new account and %+v", s.Published, s.NewAccount, s.Head, want)
			}
			if w.pending(t) || len(w.co.requests) != uploads || !slices.Equal(w.asked(t), asked) {
				t.Errorf("a pair is kept = %v, the service took %d policies and the helper was asked %v, want no pair, no policy and %v", w.pending(t), len(w.co.requests)-uploads, w.asked(t), asked)
			}
			for _, want := range []string{"already holds version 1 of your policy (" + held + ")", "nothing was signed or sent"} {
				if !strings.Contains(w.out.String(), want) {
					t.Errorf("the owner was told %q, want it to say %q", w.out, want)
				}
			}
			told := strings.Contains(w.out.String(), "could not store version 1")
			head, err := w.publisher().StateHead(t.Context(), w.paths, s)
			if told != tc.storeFails || (err != nil) != tc.storeFails || (err == nil && head.Hash() != held) {
				t.Errorf("the follower's record gives the head %+v with the error %v and the owner was told that it could not be stored = %v, want the head %q and %v", s.Head, err, told, held, tc.storeFails)
			}
			if tc.storeFails {
				if err := os.RemoveAll(record); err != nil {
					t.Fatal(err)
				}
			}
			w.writePolicy(t, changedFile)
			w.admin.In = strings.NewReader("y\n")
			if err := w.publish(t); err != nil {
				t.Fatalf("the publish after the record: %v", err)
			}
			if len(w.co.requests) != uploads+1 {
				t.Fatalf("the service took %d policies after the record, want 1", len(w.co.requests)-uploads)
			}
			draft, err := policydoc.ParseDraft(w.co.requests[uploads].GetPolicy().GetObject())
			if err != nil {
				t.Fatal(err)
			}
			if doc := draft.DraftDoc(); doc.Version != 2 || doc.Previous != held {
				t.Errorf("the policy after the record is version %d after %q, want version 2 after %q", doc.Version, doc.Previous, held)
			}
			if got, want := w.asked(t), append(slices.Clone(asked), "sign-publish"); !slices.Equal(got, want) || !slices.Contains(w.helperCalls(t)[calls:], "follow") {
				t.Errorf("the helper was asked %v and took %v after the record, want %v, after a follow", got, w.helperCalls(t)[calls:], want)
			}
		})
	}
}

func (w *world) uploadsAtEachRead() func() []int {
	var mu sync.Mutex
	var counts []int
	read := func(uint64) {
		w.co.mu.Lock()
		n := len(w.co.requests)
		w.co.mu.Unlock()
		mu.Lock()
		counts = append(counts, n)
		mu.Unlock()
	}
	w.co.onGetPolicy.Store(&read)
	return func() []int {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(counts)
	}
}

// TestAKeptPairIsSentBeforeVersionOneIsRead holds that a device with no kept pair asks for version 1 before it signs
// anything, and one with a kept pair sends it first, because the verdict on the pair's own bytes decides what becomes of it.
func TestAKeptPairIsSentBeforeVersionOneIsRead(t *testing.T) {
	t.Parallel()
	t.Run("a service that holds no version 1 is read before the first policy goes", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "", nil)
		reads := w.uploadsAtEachRead()
		if err := w.publish(t); err != nil {
			t.Fatal(err)
		}
		if got := reads(); len(got) == 0 || got[0] != 0 || len(w.co.requests) != 1 || !w.state(t).Published {
			t.Errorf("the service was read after %v policies, took %d, and the state is %+v, want a read before the first policy and then its upload", got, len(w.co.requests), w.state(t))
		}
	})
	t.Run("a pair whose upload the service stored and whose answer was lost is sent again and recorded as published", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "", nil)
		lost := func() error { return errors.New("the answer is lost") }
		w.co.afterStore.Store(&lost)
		if err := w.publish(t); err == nil || !w.pending(t) {
			t.Fatalf("the publish whose answer was lost = %v with a pair kept = %v, want an error and a kept pair", err, w.pending(t))
		}
		w.co.afterStore.Store(nil)
		reads := w.uploadsAtEachRead()
		if err := w.publish(t); err != nil {
			t.Fatalf("the rerun: %v", err)
		}
		if got := reads(); slices.Contains(got, 1) || len(w.co.requests) != 2 || w.pending(t) || !strings.Contains(w.out.String(), "Published version 1 of your policy") {
			t.Errorf("the service was read after %v policies and took %d, the pair is kept = %v, want a send before any read, and the pair recorded as published", got, len(w.co.requests), w.pending(t))
		}
	})
	t.Run("a pair that the service refuses stays on record beside a version 1 that it holds, until it is cancelled", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, "", nil)
		w.co.downPublish.Store(true)
		if err := w.publish(t); err == nil || !w.pending(t) {
			t.Fatalf("the publish that could not send = %v with a pair kept = %v, want an error and a kept pair", err, w.pending(t))
		}
		w.co.downPublish.Store(false)
		pair := w.keptPair(t)
		doc, err := pair.Doc()
		if err != nil {
			t.Fatal(err)
		}
		doc.Expires--
		other := w.signed(t, doc, w.phone)
		w.serveFirst(&commonv1.Entry{Object: other.Doc, Sigs: other.Sigs})
		w.co.refuse.Store(true)
		files := ownerFiles(t, w)
		reads := w.uploadsAtEachRead()
		if err := w.publish(t); err == nil {
			t.Fatal("the publish of a pair that the service refuses succeeded")
		}
		if after := ownerFiles(t, w); after[0] != files[0] || len(w.co.requests) != 1 || w.keptPair(t).Refused != changes.RefusedFinal {
			t.Errorf("the pair was sent %d times, its refusal is %q, and state.json changed = %v, want 1 send, a final refusal and no record", len(w.co.requests), w.keptPair(t).Refused, after[0] != files[0])
		}
		digits, err := changes.ParseID(pair.ID())
		if err != nil {
			t.Fatal(err)
		}
		if err := w.publisher().CancelChange(t.Context(), digits); err != nil {
			t.Fatal(err)
		}
		w.co.refuse.Store(false)
		if err := w.publish(t); err != nil {
			t.Fatalf("the run after the cancel: %v", err)
		}
		if head := w.state(t).Head; head == nil || head.Version != 1 || head.Hash != policydoc.Hash(other.Doc) || len(w.co.requests) != 1 || slices.Contains(reads(), 0) {
			t.Errorf("the head is %+v after %d sends and reads at %v policies, want the version 1 that the service holds, recorded after the cancel, with no send", head, len(w.co.requests), reads())
		}
	})
}
