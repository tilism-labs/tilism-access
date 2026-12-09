package publish

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"maps"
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
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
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
		renew  bool
	}{
		{"a key beside a raised threshold", stagedKeyAndThreshold, func(w *world, t *testing.T) string { return w.changeIDOf(t, "tablet") }, WaitOtherChanges, nil, false},
		{"a c- ID", stagedKeyAndThreshold, func(*world, *testing.T) string { return "c-0123456789abcdef0123456789abcdef" }, "", ErrNotStaged, false},
		{"the k- ID of a key that is no longer staged", stagedKeyAndThreshold, func(*world, *testing.T) string { return stale }, "", ErrNotStaged, false},
		{"any ID before the first publish, when nothing is staged", func(t *testing.T) *world { return newWorld(t, "", nil) }, func(*world, *testing.T) string { return stale }, "", ErrNotStaged, false},
		{"a renewal while changes are staged", stagedKeyAndThreshold, func(*world, *testing.T) string { return "" }, WaitOtherChanges, nil, true},
		{"a renewal before the first publish", func(t *testing.T) *world { return newWorld(t, "", nil) }, func(*world, *testing.T) string { return "" }, "", ErrNoHeadToRenew, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			signed, held, state := len(w.asked(t)), files(t, filepath.Join(w.paths.Owner, "held")), files(t, w.paths.Owner)[localstate.StateFile]
			app := w.publisher()
			app.Republish = tc.renew
			res, err := app.PublishApp(t.Context(), tc.change(w, t))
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

func TestPublishAppRenewsTheHeadWithNothingElseChanged(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		later time.Duration
	}{
		{"a head that is current", time.Hour},
		{"a head that has lapsed", 2 * DefaultLife},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			head := w.headDoc(t)
			w.admin.Now = func() time.Time { return time.Now().Add(tc.later) }
			w.co.now = w.admin.Now
			signed := len(w.asked(t))
			app := w.publisher()
			app.Republish = true
			res, err := app.PublishApp(t.Context(), "")
			got, state := w.headDoc(t), w.state(t).Head
			if err != nil || res.Waiting != "" || len(res.Changes) != 0 || res.Policy == nil || *res.Policy != *state || state.Version != head.Version+1 {
				t.Fatalf("the renewal = %+v, %v with the head %+v, want version %d with no change and nothing awaited", res, err, state, head.Version+1)
			}
			if same, err := policy.Unchanged(head, got); err != nil || !same || got.Expires <= head.Expires {
				t.Errorf("the renewed policy is unchanged from the head = %v (%v) and expires at %d against the head's %d, want nothing but a later expiry", same, err, got.Expires, head.Expires)
			}
			if asked := w.signedSince(t, signed); !slices.Equal(asked, []string{"sign-publish"}) || w.pending(t) {
				t.Errorf("the helper was asked to sign %v and a pair is kept: %v, want 1 sign-publish and no pair", asked, w.pending(t))
			}
		})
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
	read, admin := p384LineOf(t), newKeyLine(t)
	head := policydoc.Doc{
		Tenant: tenant, Version: 1, Expires: 2_000_000_000, AdminThreshold: 1,
		AdminKeys: policydoc.NewList(policydoc.AdminKey{Key: admin, Label: "mac", Kind: "software"}),
		ReadKeys:  policydoc.NewList(policydoc.ReadKey{Key: read, Device: "mac", SealKey: sealKeyNamed(t, "A")}),
	}
	a := keys.State{ReadKey: read, SealKey: sealKeyNamed(t, "A"), Keys: []keys.Key{{Pub: admin, Signer: signer.Config{Kind: signer.KindExec}}}}
	b := a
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
		{"the head's own content, with the head's seal key", a, head, false},
		{"the head with another seal key", a, withB, false},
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
	delete(w.co.hostKeys, "web1")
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

func TestPublishAppRecordsTheVersionOneThatTheServiceHolds(t *testing.T) {
	t.Parallel()
	w := unrecordedWorld(t)
	asked, uploads := w.asked(t), len(w.co.requests)
	res, err := w.publishApp(t, "")
	head := keys.Head{Version: 1, Hash: policydoc.Hash(w.co.stored[1].GetObject()), Threshold: 1}
	if err != nil || res.Policy == nil || *res.Policy != head || len(res.Changes) != 0 || res.Waiting != "" || len(res.PostedTo) != 0 || len(res.Refused) != 0 {
		t.Errorf("publishApp = %+v, %v, want the head %+v and nothing else", res, err, head)
	}
	if !slices.Equal(w.asked(t), asked) || len(w.co.requests) != uploads {
		t.Errorf("the helper was asked %v and the service took %d policies, want %v and none", w.asked(t), len(w.co.requests)-uploads, asked)
	}
}

func TestAFirstPublishOfTheAppFormNeedsATerminalOnlyWhenNoHelperShowsIt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world)
		wantErr error
	}{
		{name: "an exec helper that batches, which approves the pair before the recovery keys sign"},
		{name: "a software key, which shows the owner nothing", prepare: withKeyOf(signer.KindFile), wantErr: ErrNeedsTerminal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			if tc.prepare != nil {
				tc.prepare(t, w)
			}
			res, err := w.publishApp(t, "")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || res.Policy != nil || w.pending(t) || len(w.asked(t)) != 0 || len(w.co.requests) != 0 {
					t.Errorf("publishApp = %+v, %v, want %v with nothing signed, kept or sent", res, err, tc.wantErr)
				}
				return
			}
			if err != nil || res.Policy == nil || res.Policy.Version != 1 || !slices.Equal(w.asked(t), firstAsked) || w.pending(t) {
				t.Errorf("publishApp = %+v, %v, want version 1 published after %v and nothing kept", res, err, firstAsked)
			}
		})
	}
}

// callOfTheApp is the iPhone app's side of a call, which holds the admin key and the read key of the device: `--key admin`
// answers as the signertest helper and `--key read` as its other key. It logs each request as its role and subcommand, in order.
type callOfTheApp struct {
	mu    sync.Mutex
	asked []string
	// admin is the helper process that answers `--key admin` when a test needs the helper's own settings, such as its seal key.
	// It is nil for the signertest helper of this process.
	admin *signerHelper
}

const phoneRecoveryPassphrase = "the phone's recovery passphrase"

func writePhoneRecoveryFile(t *testing.T, path, name string) ssh.PublicKey {
	t.Helper()
	key := signertest.Key(name)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "recovery-1", []byte(phoneRecoveryPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", []byte(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))+" recovery-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return pub
}

// takePhoneRecoveryKey is the recovery key that a call passes to the first publish, the file at file under
// [phoneRecoveryPassphrase] ([takeCallRecoveryKey]). It returns the passphrase file's path, so that a test can look that it is
// gone.
func takePhoneRecoveryKey(t *testing.T, file string) (keys.CallRecoveryKey, string) {
	t.Helper()
	return takeCallRecoveryKey(t, file, phoneRecoveryPassphrase)
}

func takeCallRecoveryKey(t *testing.T, file, pass string) (keys.CallRecoveryKey, string) {
	t.Helper()
	passFile := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(passFile, []byte(pass), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := keys.TakeCallRecoveryKey(file, passFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Clear)
	return key, passFile
}

func (w *world) firstPublisher(t *testing.T) Publisher {
	t.Helper()
	p := w.publisher()
	p.RecoveryKey, _ = takePhoneRecoveryKey(t, w.phoneRecoveryFile)
	return p
}

func TestAFirstPublishInACallSignsTheKeyListWithThePhonesRecoveryKeyFile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		other  bool
		signed []string
	}{
		{name: "the anchor's recovery key signs the key list", signed: []string{"read sign", "admin sign-first-publish", "read sign"}},
		{name: "another key's file is refused before anything signs", other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newAppWorld(t, nil)
			file := w.phoneRecoveryFile
			if tc.other {
				file = filepath.Join(t.TempDir(), "other")
				writePhoneRecoveryFile(t, file, "another phone's recovery-1")
			}
			key, passFile := takePhoneRecoveryKey(t, file)
			p := w.publisher()
			p.RecoveryKey = key
			res, err := p.PublishApp(w.context(t), "")
			switch {
			case tc.other && (err == nil || !strings.Contains(err.Error(), "is not this device's recovery key") || res.Policy != nil):
				t.Errorf("publishApp = %+v, %v, want the refusal of another key's file", res, err)
			case !tc.other && (err != nil || res.Policy == nil || res.Policy.Version != 1):
				t.Fatalf("publishApp = %+v, %v, want version 1 published", res, err)
			}
			if !slices.Equal(w.app.signed(), tc.signed) {
				t.Errorf("the app was asked to sign %v, want %v", w.app.signed(), tc.signed)
			}
			if _, err := os.Lstat(passFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the passphrase file: %v, want it removed", err)
			}
		})
	}
}

// newAppWorld is a world of the iPhone as its first device: the admin key mac and the read key sign through the call's
// callback ([world.context]), and its 1 recovery key is the software key file at w.phoneRecoveryFile, which a call passes to
// the first publish.
func newAppWorld(t *testing.T, mutate func(*keys.State)) *world {
	t.Helper()
	app := &callOfTheApp{}
	line := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	file := filepath.Join(t.TempDir(), "recovery-1")
	recoveryPub := writePhoneRecoveryFile(t, file, "the phone's recovery-1")
	w := newWorld(t, "", func(s *keys.State) {
		i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "mac" })
		s.Keys[i].Signer = signer.Config{Kind: signer.KindExec, Cmd: []string{"--key", "admin"}, Pub: signertest.Pub()}
		s.Keys = append(s.Keys[:2], keys.Key{Label: "recovery-1", Pub: line(recoveryPub), Storage: signer.StorageSoftware,
			Kind: "recovery", Signer: signer.Config{Kind: signer.KindFile, Path: file}})
		s.ReadKey, s.ReadKeyStore = line(signertest.OtherPublicKey()), "app"
		if mutate != nil {
			mutate(s)
		}
	}, func(o *worldOptions) {
		o.coordinator = func(t *testing.T, anchor []ssh.PublicKey, _ ssh.PublicKey, verifier *sshsig.OpenSSHVerifier) *coordinatorFake {
			return startCoordinator(t, anchor, signertest.OtherPublicKey(), verifier)
		}
	})
	w.app, w.phoneRecoveryFile = app, file
	return w
}

func (a *callOfTheApp) sign(argv []string, stdin []byte) (stdout, stderr []byte, status int, err error) {
	role, args := argv[1], argv[2:]
	a.mu.Lock()
	a.asked = append(a.asked, role+" "+args[0])
	a.mu.Unlock()
	if role == "admin" && a.admin != nil {
		return a.admin.serve(args, stdin)
	}
	serve := signertest.Serve
	if role == "read" {
		serve = signertest.ServeOther
	}
	var out, errOut bytes.Buffer
	status = serve(args, bytes.NewReader(stdin), &out, &errOut)
	return out.Bytes(), errOut.Bytes(), status, nil
}

func (a *callOfTheApp) signed() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(a.asked), func(r string) bool {
		return !strings.HasSuffix(r, " sign") && !strings.HasSuffix(r, " sign-first-publish")
	})
}
