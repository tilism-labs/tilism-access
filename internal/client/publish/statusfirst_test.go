package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

type firstAnswer string

const (
	answerNone       firstAnswer = "the service holds no version 1"
	answerUnrecorded firstAnswer = "the service holds a version 1 that this device has not recorded"
	answerUnlearned  firstAnswer = "this device could not learn what the service holds"
	answerExpired    firstAnswer = "the service holds a version 1 that has expired"
)

func unrecordedWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, "", nil)
	before := w.state(t)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	if err := keys.Save(w.paths.Owner, before); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.paths.Owner, localstate.FollowerFile)); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) serveFirst(entry *commonv1.Entry) {
	w.co.mu.Lock()
	defer w.co.mu.Unlock()
	if w.co.stored == nil {
		w.co.stored = map[uint64]*commonv1.Entry{}
	}
	w.co.stored[1] = entry
}

func (w *world) resignedFirst(t *testing.T, key ssh.Signer, edit func(*policydoc.Doc)) *commonv1.Entry {
	t.Helper()
	doc := w.headDoc(t)
	edit(&doc)
	signed := w.signed(t, doc, key)
	return &commonv1.Entry{Object: signed.Doc, Sigs: signed.Sigs}
}

func withExtraAdmin(t *testing.T, w *world) *commonv1.Entry {
	t.Helper()
	_, line := ed25519Signer(t)
	return w.resignedFirst(t, w.phone, func(d *policydoc.Doc) {
		d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: line, Label: "extra", Kind: "software"})...)
	})
}

func ownerFiles(t *testing.T, w *world) [3]string {
	t.Helper()
	var out [3]string
	for i, name := range []string{localstate.StateFile, localstate.PendingPublishFile, localstate.FollowerFile} {
		raw, err := os.ReadFile(filepath.Join(w.paths.Owner, name)) //nolint:gosec // G304: a file of the test's own state directory
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		out[i] = string(raw)
	}
	return out
}

func TestStatusAsksTheServiceForVersionOneWhenNoHeadIsStored(t *testing.T) {
	t.Parallel()
	phoneDoc := func(edit func(*policydoc.Doc)) func(*testing.T, *world) {
		return func(t *testing.T, w *world) { w.serveFirst(w.resignedFirst(t, w.phone, edit)) }
	}
	tests := []struct {
		name      string
		held      bool
		prepare   func(t *testing.T, w *world)
		verifier  bool
		want      firstAnswer
		unverif   bool
		reasoning string
		refused   bool
		editsSelf bool
	}{
		{name: "a service that holds no version 1", want: answerNone},
		{name: "a service that is unavailable", prepare: func(_ *testing.T, w *world) { w.co.getPolicyFailsAt.Store(1) }, want: answerUnlearned, reasoning: "could not be asked"},
		{name: "a read token that the service refuses", refused: true, prepare: func(_ *testing.T, w *world) {
			w.co.mu.Lock()
			defer w.co.mu.Unlock()
			w.co.anchorRead = nil
		}, want: answerUnlearned, reasoning: "could not be asked"},
		{name: "the version 1 that this device's own first publish made", held: true, want: answerUnrecorded},
		{name: "a version 1 of another tenant that this device's key signed", held: true,
			prepare: phoneDoc(func(d *policydoc.Doc) { d.Tenant = otherTenant }), want: answerUnlearned, reasoning: "the tenant"},
		{name: "a version 1 that only a key that is not this device's signed", held: true, prepare: func(t *testing.T, w *world) {
			other, _ := ed25519Signer(t)
			w.serveFirst(w.resignedFirst(t, other, func(*policydoc.Doc) {}))
		}, want: answerUnlearned, reasoning: "could not be checked"},
		{name: "a version 1 with 1 more admin key than the state holds", held: true,
			prepare: func(t *testing.T, w *world) { w.serveFirst(withExtraAdmin(t, w)) }, want: answerUnlearned, reasoning: "could not be checked"},
		{name: "a version 1 of 4 MiB and 1 byte", held: true, prepare: func(_ *testing.T, w *world) {
			w.serveFirst(&commonv1.Entry{Object: bytes.Repeat([]byte("x"), policydoc.MaxDocument+1), Sigs: w.co.stored[1].GetSigs()})
		}, want: answerUnlearned, reasoning: "could not be asked"},
		{name: "a version 1 whose signatures cannot be checked to a verdict", held: true, verifier: true, want: answerUnlearned, unverif: true, reasoning: "could not be checked"},
		{name: "a version 1 that has expired", held: true, prepare: func(_ *testing.T, w *world) { w.later(DefaultLife + time.Hour) }, want: answerExpired},
		{name: "a follower's record that an earlier run left, and no version 1", prepare: func(t *testing.T, w *world) {
			s := w.state(t)
			anchor := s.FirstAnchor("sha256:" + strings.Repeat("a", 64))
			if err := followerstore.New(filepath.Join(w.paths.Owner, localstate.FollowerFile)).WriteAnchor(t.Context(), anchor); err != nil {
				t.Fatal(err)
			}
		}, want: answerNone},
		{name: "a state that is rewritten to name another service during the call", editsSelf: true, prepare: func(t *testing.T, w *world) {
			second := startCoordinator(t, w.co.anchor, w.co.anchorRead[0], w.verifier)
			rewrite := func(uint64) {
				s, err := keys.Load(w.paths.Owner)
				if err == nil {
					s.CoordinatorURL, s.CoordinatorPin = second.service.URL(), second.service.Pin().String()
					err = keys.Save(w.paths.Owner, s)
				}
				if err != nil {
					panic(err)
				}
			}
			w.co.onGetPolicy.Store(&rewrite)
		}, want: answerNone},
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
			var asked []uint64
			var mu sync.Mutex
			record := func(version uint64) { mu.Lock(); asked = append(asked, version); mu.Unlock() }
			if hook := w.co.onGetPolicy.Load(); hook != nil {
				inner := *hook
				record = func(version uint64) { inner(version); mu.Lock(); asked = append(asked, version); mu.Unlock() }
			}
			w.co.onGetPolicy.Store(&record)
			state, files, calls := w.state(t), ownerFiles(t, w), w.co.calls.Load()
			p := w.publisher()
			if tc.verifier {
				p.Verifier = noVerdict{p.Verifier, policydoc.Namespace}
			}
			st, err := p.Status(t.Context(), StatusAsk{})
			if got := w.co.calls.Load() - calls; got != 1 || (!tc.refused && !slices.Equal(asked, []uint64{1})) {
				t.Errorf("the run made %d calls, and the service was asked for versions %v, want 1 call, for version 1", got, asked)
			}
			after := ownerFiles(t, w)
			if tc.editsSelf {
				after[0] = files[0]
			}
			if after != files {
				t.Error("the run changed state.json, the pending file or the follower's record, or made one")
			}
			if tc.want == answerExpired {
				if err == nil || !strings.Contains(err.Error(), "expired at") || !strings.Contains(err.Error(), "no head") {
					t.Errorf("Status = %+v, %v, want the error that says that the service's version 1 expired and that no head is recorded", st, err)
				}
				return
			}
			account := keys.Account{Tenant: state.Tenant, URL: state.CoordinatorURL, Pin: state.CoordinatorPin}
			if err != nil || st.Account != account {
				t.Fatalf("Status = %+v, %v, want no error and the account %+v that the state named when it was read", st, err, account)
			}
			if got := firstAnswerOf(st); got != tc.want {
				t.Fatalf("Status = %+v, which is %q, want %q", st, got, tc.want)
			}
			switch tc.want {
			case answerUnlearned:
				if st.Unlearned.CannotVerify != tc.unverif || !strings.Contains(st.Unlearned.Reason, tc.reasoning) || !slices.Equal(st.Notes, []string{st.Unlearned.Reason}) {
					t.Errorf("Unlearned = %+v and Notes = %q, want a check that did not run = %v, a reason that says %q, and it as the 1 note", *st.Unlearned, st.Notes, tc.unverif, tc.reasoning)
				}
			case answerUnrecorded:
				served := w.co.stored[1].GetObject()
				doc := w.headDoc(t)
				var labels []string
				for _, a := range st.Head.Admins {
					labels = append(labels, a.Label)
				}
				slices.Sort(labels)
				if st.Head.Version != 1 || st.Head.Hash != policydoc.Hash(served) || !slices.Equal(labels, labelsOf(doc)) || len(st.Servers) != 0 || len(st.Notes) != 1 || st.Clean() {
					t.Errorf("the head is %+v with the notes %q and %d servers, want version 1, the served hash, the admin keys %q, no server and 1 note", st.Head, st.Notes, len(st.Servers), labelsOf(doc))
				}
				if st.Account.URL != doc.Services.CoordinatorURL || st.Account.Pin != doc.Services.CoordinatorPin {
					t.Errorf("the account is %q with the pin %q, want the coordinator_url %q and coordinator_pin %q of the served version 1, byte for byte", st.Account.URL, st.Account.Pin, doc.Services.CoordinatorURL, doc.Services.CoordinatorPin)
				}
			case answerExpired:
				t.Fatal("an expired version 1 returns above, with an error")
			case answerNone:
				if len(st.Info) != 1 || !strings.Contains(st.Info[0], "No policy is published yet") || !st.Clean() {
					t.Errorf("Status = %+v, want the 1 line that says that no policy is published and nothing to look at", st)
				}
			}
		})
	}
}

func firstAnswerOf(st Status) firstAnswer {
	switch {
	case st.Unlearned != nil && st.Head == nil:
		return answerUnlearned
	case st.Unlearned == nil && st.Head != nil && len(st.Info) == 0:
		return answerUnrecorded
	case st.Unlearned == nil && st.Head == nil && len(st.Info) == 1 && len(st.Notes) == 0:
		return answerNone
	}
	return ""
}

func TestAVersionOneThatTheStateDoesNotHoldIsRefusedByEveryWalkOfTheFirstPublish(t *testing.T) {
	t.Parallel()
	w := unrecordedWorld(t)
	entry := withExtraAdmin(t, w)
	w.serveFirst(entry)
	t.Run("status", func(t *testing.T) {
		st, err := w.publisher().Status(t.Context(), StatusAsk{})
		if err != nil || st.Unlearned == nil || st.Head != nil {
			t.Errorf("Status = %+v, %v, want the answer of a device that could not learn what the service holds", st, err)
		}
	})
	t.Run("the store of the published head", func(t *testing.T) {
		draft, err := policydoc.ParseDraft(entry.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		s := w.state(t)
		s.Accepted(draft.DraftDoc(), entry.GetObject())
		err = w.publisher().storeOwnHead(t.Context(), w.paths, s, policydoc.Signed{Doc: entry.GetObject(), Sigs: entry.GetSigs()})
		if !errors.Is(err, policydoc.ErrInvalid) {
			t.Errorf("storeOwnHead = %v, want a refusal of the version 1 that names a key that the state lacks", err)
		}
	})
	t.Run("tilism publish", func(t *testing.T) {
		files, uploads := ownerFiles(t, w), len(w.co.requests)
		if err := w.publish(t); err == nil || ownerFiles(t, w) != files || len(w.co.requests) != uploads {
			t.Errorf("publish = %v, want a refusal of the version 1 that names a key that the state lacks, with no file changed and no policy sent", err)
		}
	})
}
