package publish

import (
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func (w *world) publishApp(t *testing.T, change string) (AppResult, error) {
	t.Helper()
	return w.publisher().PublishApp(t.Context(), change)
}

func (w *world) changeIDOf(t *testing.T, label string) string {
	t.Helper()
	for _, k := range w.state(t).Keys {
		if k.Label == label {
			id, err := keys.KeyChangeID(k.Pub)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	t.Fatalf("the owner state holds no key %q", label)
	return ""
}

func (w *world) keyAdd(t *testing.T, label string) keys.StagedChange {
	t.Helper()
	return keys.StagedChange{ID: w.changeIDOf(t, label), Kind: keys.KindKeyAdd, Label: label}
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own state directory
		rel, _ := filepath.Rel(dir, path)
		out[rel] = string(raw)
		return err
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return out
}

func (w *world) pending(t *testing.T) bool {
	t.Helper()
	kept, err := localstate.PendingPublishExists(w.paths.Owner)
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

func TestChooseIsTheOwnerOfWhatARunPublishes(t *testing.T) {
	t.Parallel()
	move := keys.StagedChange{ID: "k-1", Kind: keys.KindKeyMove, Label: "new"}
	add := keys.StagedChange{ID: "k-2", Kind: keys.KindKeyAdd, Label: "tablet"}
	seal := keys.StagedChange{ID: keys.SealKeyID, Kind: keys.KindSealKey}
	threshold := keys.StagedChange{ID: "t-2", Kind: keys.KindThreshold, Threshold: 2}
	tests := []struct {
		name   string
		staged []keys.StagedChange
		change string
		want   []keys.StagedChange
		err    error
	}{
		{"a move, a seal key and a key", []keys.StagedChange{add, move, seal}, "", []keys.StagedChange{move}, nil},
		{"a seal key and a threshold", []keys.StagedChange{threshold, seal}, "", []keys.StagedChange{seal}, nil},
		{"a key and a threshold", []keys.StagedChange{add, threshold}, "", []keys.StagedChange{add, threshold}, nil},
		{"nothing staged", nil, "", nil, nil},
		{"an ID among 2", []keys.StagedChange{add, threshold}, add.ID, nil, errOtherChanges},
		{"an ID alone", []keys.StagedChange{add}, add.ID, []keys.StagedChange{add}, nil},
		{"a seal key's ID beside a key", []keys.StagedChange{add, seal}, keys.SealKeyID, nil, errOtherChanges},
		{"an ID that nothing staged has", []keys.StagedChange{add}, "k-3", nil, ErrNotStaged},
		{"an ID that only a prefix of one has", []keys.StagedChange{add}, "k-", nil, ErrNotStaged},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := choose(tc.staged, tc.change)
			if !errors.Is(err, tc.err) || !slices.Equal(got, tc.want) {
				t.Errorf("choose(%v, %q) = %v, %v, want %v, %v", tc.staged, tc.change, got, err, tc.want, tc.err)
			}
		})
	}
	if err := runnable([]keys.StagedChange{move}); !errors.Is(err, errMoveRun) {
		t.Errorf("a staged key-move is runnable: %v, want %v until #1128 builds its run", err, errMoveRun)
	}
}

func TestPublishAppSignsNothingBeforeItEndsAtOtherChangesOrAnUnknownID(t *testing.T) {
	t.Parallel()
	stale, err := keys.KeyChangeID(lineOf(p256Key(t)))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		world  func(t *testing.T) *world
		change func(w *world, t *testing.T) string
		wait   string
		err    error
	}{
		{"a key beside a raised threshold", stagedKeyAndThreshold, func(w *world, t *testing.T) string { return w.changeIDOf(t, "tablet") }, WaitOtherChanges, nil},
		{"a c- ID", stagedKeyAndThreshold, func(*world, *testing.T) string { return "c-0123456789abcdef0123456789abcdef" }, "", ErrNotStaged},
		{"the k- ID of a key that is no longer staged", stagedKeyAndThreshold, func(*world, *testing.T) string { return stale }, "", ErrNotStaged},
		{"any ID before the first publish, when nothing is staged", func(t *testing.T) *world { return newWorld(t, "", nil) }, func(*world, *testing.T) string { return stale }, "", ErrNotStaged},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			signed, held, state := len(w.asked(t)), files(t, filepath.Join(w.paths.Owner, "held")), files(t, w.paths.Owner)[localstate.StateFile]
			res, err := w.publishApp(t, tc.change(w, t))
			if !errors.Is(err, tc.err) || res.Waiting != tc.wait || res.Policy != nil {
				t.Errorf("publishApp = %+v, %v, want waiting %q, no policy and %v", res, err, tc.wait, tc.err)
			}
			if tc.wait != "" && len(res.Changes) != 2 {
				t.Errorf("the run that ends at %s lists %v, want the 2 staged changes", tc.wait, res.Changes)
			}
			if got := w.signedSince(t, signed); len(got) != 0 {
				t.Errorf("the helper was asked to sign %v before the run ended", got)
			}
			if w.pending(t) || !maps.Equal(files(t, filepath.Join(w.paths.Owner, "held")), held) || files(t, w.paths.Owner)[localstate.StateFile] != state {
				t.Error("the run kept a pair, or changed the held documents or the owner state, before it ended")
			}
		})
	}
}

func stagedKeyAndThreshold(t *testing.T) *world {
	t.Helper()
	w := publishedWorld(t)
	w.stageKey(t, "tablet")
	w.setState(t, func(s *keys.State) { s.Require = 2 })
	return w
}

func TestPublishAppPublishesTheOneNamedChange(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.stageKey(t, "tablet")
	signed := len(w.asked(t))
	res, err := w.publishApp(t, w.changeIDOf(t, "tablet"))
	if err != nil {
		t.Fatalf("publishApp: %v", err)
	}
	head := w.state(t).Head
	if res.Waiting != "" || res.Policy == nil || *res.Policy != *head || head.Version != 2 || !slices.Equal(res.Changes, []keys.StagedChange{w.keyAdd(t, "tablet")}) {
		t.Errorf("publishApp = %+v, head %+v, want the key published as version 2 and nothing awaited", res, head)
	}
	if got := w.signedSince(t, signed); !slices.Equal(got, []string{"sign-publish"}) {
		t.Errorf("the helper was asked to sign %v, want 1 sign-publish", got)
	}
}

func TestPublishAppSignsTheCompileThatClassifiedTheStagedChanges(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.stageKey(t, "tablet")
	app := w.publisher()
	app.afterClassifyOverride = func() { w.writePolicy(t, breakGlassFile(t)) }
	if _, err := app.PublishApp(t.Context(), w.changeIDOf(t, "tablet")); err != nil {
		t.Fatalf("publishApp: %v", err)
	}
	head := w.headDoc(t)
	if tablet := slices.ContainsFunc(adminKeys(head), func(k policydoc.AdminKey) bool { return k.Label == "tablet" }); head.BreakGlass.Len() != 0 || !tablet {
		t.Errorf("the published policy has %d break-glass keys and the tablet = %t, want the file as it was classified and the tablet", head.BreakGlass.Len(), tablet)
	}
}

// sealKeyWorld is a published world whose head holds seal key A while the helper answers B, with the key tablet and an edit of
// policy.yaml staged as well, so that a Force publish has 3 changes to choose from.
func sealKeyWorld(t *testing.T) *world {
	t.Helper()
	w := helperWorld(t, sealKeyNamed(t, "A"))
	w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, "B"))
	w.stageKey(t, "tablet")
	w.writePolicy(t, changedFile)
	return w
}

func TestPublishAppPublishesASealKeyAloneAndThenTheRest(t *testing.T) {
	t.Parallel()
	w := sealKeyWorld(t)
	before := w.headDoc(t)
	res, err := w.publishApp(t, "")
	if err != nil {
		t.Fatalf("the 1st publishApp: %v", err)
	}
	sealed := before
	sealed.ReadKeys = policy.WithOwnSealKey(before.ReadKeys, w.state(t))
	if only, err := policy.Unchanged(sealed, w.headDoc(t)); err != nil || !only {
		t.Errorf("the published policy is the head with the seal key and nothing else = %v (%v)", only, err)
	}
	edit := keys.StagedChange{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit}
	if want := []keys.StagedChange{w.keyAdd(t, "tablet"), edit}; res.Waiting != WaitOtherChanges || res.Policy == nil || res.Policy.Version != 2 || !slices.Equal(res.Changes, want) {
		t.Errorf("the 1st run = %+v, want version 2 published and %v left", res, want)
	}
	res, err = w.publishApp(t, "")
	if err != nil {
		t.Fatalf("the 2nd publishApp: %v", err)
	}
	if want := []keys.StagedChange{w.keyAdd(t, "tablet"), edit}; res.Waiting != "" || res.Policy == nil || res.Policy.Version != 3 || !slices.Equal(res.Changes, want) {
		t.Errorf("the 2nd run = %+v, want version 3 published with %v", res, want)
	}
}

func TestPublishAppSendsAKeptSealPairBesideOtherChanges(t *testing.T) {
	t.Parallel()
	w := helperWorld(t, sealKeyNamed(t, "A"))
	w.helper.set(t, signertest.SealPubEnv, sealKeyNamed(t, "B"))
	w.stageKey(t, "tablet")
	w.co.downPublish.Store(true)
	if _, err := w.publishApp(t, ""); err == nil || !w.pending(t) {
		t.Fatalf("the run against a coordinator that takes no policy = %v and keeps a pair: %v, want an error and a kept pair", err, w.pending(t))
	}
	w.co.downPublish.Store(false)
	signed := len(w.asked(t))
	res, err := w.publishApp(t, "")
	if err != nil {
		t.Fatalf("the run that sends the kept pair: %v", err)
	}
	if want := []keys.StagedChange{w.keyAdd(t, "tablet")}; res.Waiting != WaitOtherChanges || !slices.Equal(res.Changes, want) || w.headSealKey(t) != sealKeyNamed(t, "B") {
		t.Errorf("the run = %+v and the head's seal key is %q, want the seal key sent and %v left", res, w.headSealKey(t), want)
	}
	if got := w.signedSince(t, signed); len(got) != 0 {
		t.Errorf("the run asked the helper to sign %v, want no new approval for a kept pair", got)
	}
}

func TestPublishAppSendsAKeptPairBeforeItChoosesAnything(t *testing.T) {
	t.Parallel()
	stale, err := keys.KeyChangeID(lineOf(p256Key(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"", stale} {
		t.Run("change "+change, func(t *testing.T) {
			t.Parallel()
			w := helperWorld(t, sealKeyNamed(t, "A"))
			w.stageKey(t, "tablet")
			w.co.downPublish.Store(true)
			if err := w.publish(t); err == nil || !w.pending(t) {
				t.Fatalf("the terminal's publish against a coordinator that takes no policy = %v and keeps a pair: %v, want an error and a kept pair", err, w.pending(t))
			}
			w.co.downPublish.Store(false)
			w.setState(t, func(s *keys.State) { s.SealKey = sealKeyNamed(t, "B") })
			signed := len(w.asked(t))
			res, err := w.publishApp(t, change)
			if want := []keys.StagedChange{sealKey}; err != nil || res.Waiting != WaitOtherChanges || res.Policy == nil || res.Policy.Version != 2 || !slices.Equal(res.Changes, want) {
				t.Errorf("publishApp = %+v, %v, want the pair published as version 2 and %v left", res, err, want)
			}
			if got := w.signedSince(t, signed); len(got) != 0 || w.pending(t) || w.headSealKey(t) == sealKeyNamed(t, "B") {
				t.Errorf("the helper was asked %v, a pair is kept: %v and the head's seal key is %q, want no approval, no pair and the seal key still staged", got, w.pending(t), w.headSealKey(t))
			}
		})
	}
}

func TestPublishAppSendsAKeptRepublishPair(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.republish = true
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil || !w.pending(t) {
		t.Fatalf("the republish against a coordinator that takes no policy = %v and keeps a pair: %v, want an error and a kept pair", err, w.pending(t))
	}
	w.republish = false
	w.co.downPublish.Store(false)
	signed := len(w.asked(t))
	res, err := w.publishApp(t, "")
	if err != nil || res.Waiting != "" || res.Policy == nil || res.Policy.Version != 2 || len(res.Changes) != 0 || w.pending(t) || len(w.signedSince(t, signed)) != 0 {
		t.Errorf("publishApp = %+v, %v, a pair is kept: %v, want the republish sent as version 2 with nothing carried and no approval", res, err, w.pending(t))
	}
}

func TestSealOnlyIsThePairThatAddsTheSealKeyAndNothingElse(t *testing.T) {
	t.Parallel()
	w := helperWorld(t, sealKeyNamed(t, "A"))
	head := w.headDoc(t)
	b := w.state(t)
	b.SealKey = sealKeyNamed(t, "B")
	withB := head
	withB.ReadKeys = policy.WithOwnSealKey(head.ReadKeys, b)
	tests := []struct {
		name  string
		state keys.State
		saved policydoc.Doc
		want  bool
	}{
		{"the head with the state's seal key", b, withB, true},
		{"the head's own content, with a seal key that differs", b, head, false},
		{"the head's own content, with the head's seal key", w.state(t), head, false},
		{"the head with another seal key", w.state(t), withB, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sealOnly(tc.state, head, tc.saved); got != tc.want {
				t.Errorf("sealOnly = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPublishAppEndsAtCoSignersForAChangeThatNeedsMoreKeys(t *testing.T) {
	t.Parallel()
	w := thresholdTwoWorld(t)
	w.stageKey(t, "tablet")
	id := w.changeIDOf(t, "tablet")
	want := []keys.StagedChange{w.keyAdd(t, "tablet")}
	res, err := w.publishApp(t, id)
	if err != nil || res.Waiting != WaitCoSigners || res.Policy != nil || !slices.Equal(res.Changes, want) || !w.pending(t) {
		t.Fatalf("the 1st run = %+v, %v and keeps a pair: %v, want co-signers, no policy, %v and a kept pair", res, err, w.pending(t), want)
	}
	signed := len(w.asked(t))
	res, err = w.publishApp(t, id)
	if err != nil || res.Waiting != WaitCoSigners || res.Policy != nil || len(w.signedSince(t, signed)) != 0 {
		t.Errorf("the rerun = %+v, %v and asked %v, want co-signers again with no approval", res, err, w.signedSince(t, signed))
	}
}

type readCounter struct{ n int }

func (r *readCounter) Read(p []byte) (int, error) {
	r.n += len(p)
	return copy(p, "y\n"), nil
}

func TestPublishAppAsksNoQuestionWhateverTheTerminal(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	signWithKeyFile(t, w)
	in := &readCounter{}
	w.admin.Terminal, w.admin.In = true, io.Reader(in)
	if res, err := w.publishApp(t, keys.SealKeyID); !errors.Is(err, ErrNeedsTerminal) || res.Policy != nil || in.n != 0 || w.pending(t) {
		t.Errorf("publishApp = %+v, %v, read %d bytes and keeps a pair: %v, want %v with nothing read or kept", res, err, in.n, w.pending(t), ErrNeedsTerminal)
	}
}

func TestPublishAppListsEachServerOnceInPostedToAndRefused(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatal(err)
	}
	first, _ := w.co.chainAt(t, "web2", 0)
	w.holdAfter(t, first, func(*bundle.Grants) {})
	w.stageKey(t, "tablet")
	w.co.needsHostKey.Store(true)
	w.co.keyHost(t, "web2")
	res, err := w.publishApp(t, w.changeIDOf(t, "tablet"))
	if err != nil {
		t.Fatalf("publishApp: %v", err)
	}
	if res.Policy == nil || !slices.Equal(res.PostedTo, []string{"web2"}) || !slices.Equal(res.Refused, []string{"web1"}) {
		t.Errorf("publishApp = %+v, want web2 posted once, web1 refused and the policy published", res)
	}
}

func TestPublishAppSendsAPairThatTheTerminalFormKept(t *testing.T) {
	t.Parallel()
	w := failedLaterWorld(t)
	before := w.headDoc(t)
	signed := len(w.asked(t))
	res, err := w.publishApp(t, "")
	if err != nil {
		t.Fatalf("publishApp: %v", err)
	}
	if want := []keys.StagedChange{{ID: keys.PolicyEditID, Kind: keys.KindPolicyEdit}}; res.Waiting != "" || res.Policy == nil || res.Policy.Version != 2 || !slices.Equal(res.Changes, want) {
		t.Errorf("publishApp = %+v, want the kept edit published as version 2: %v", res, want)
	}
	if edited, err := policy.EditsBeyondKeys(before, w.headDoc(t)); err != nil || !edited {
		t.Errorf("the head holds the kept edit = %t (%v), want true", edited, err)
	}
	if got := w.signedSince(t, signed); len(got) != 0 {
		t.Errorf("the run asked the helper to sign %v, want no new approval for a kept pair", got)
	}
}

func TestAFirstPublishOfTheAppFormNeedsATerminalToday(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "", nil)
	if res, err := w.publishApp(t, ""); !errors.Is(err, ErrNeedsTerminal) || res.Policy != nil || w.pending(t) || len(w.asked(t)) != 0 {
		t.Errorf("publishApp = %+v, %v, want %v with nothing signed or kept", res, err, ErrNeedsTerminal)
	}
}
