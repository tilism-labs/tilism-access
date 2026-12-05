package publish

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/proto/wire"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const changedFile = "hosts: {}\nroles:\n  deploy: {account: deploy}\n"

var firstAsked = []string{"sign-first-publish"}

func publishedWorld(t *testing.T, opts ...worldOption) *world {
	t.Helper()
	w := newWorld(t, "", nil, opts...)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	return w
}

func failedLaterWorld(t *testing.T) *world {
	t.Helper()
	w := publishedWorld(t)
	w.writePolicy(t, changedFile)
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("the 2nd publish succeeded against a coordinator that refuses to take a policy")
	}
	w.co.downPublish.Store(false)
	w.admin.In = strings.NewReader("n\n")
	return w
}

func (w *world) headDoc(t *testing.T) policydoc.Doc {
	t.Helper()
	doc, err := w.tryHeadDoc()
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func (w *world) tryHeadDoc() (policydoc.Doc, error) {
	draft, err := policydoc.ParseDraft(w.co.head.GetObject())
	if err != nil {
		return policydoc.Doc{}, err
	}
	return draft.DraftDoc(), nil
}

func TestLaterPublishSignsTheVersionAfterTheHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		file      string
		republish bool
		changes   bool
	}{
		{"a changed file", changedFile, false, true},
		{"an unchanged file with --republish", "hosts: {}\n", true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			head, first := w.headDoc(t), w.state(t).Head
			w.writePolicy(t, tc.file)
			w.republish = tc.republish
			if err := w.publish(t); err != nil {
				t.Fatalf("publish: %v", err)
			}
			if len(w.co.requests) != 2 || len(w.co.tokenKeys) != 2 {
				t.Fatalf("the coordinator took %d requests with %d call tokens, want 2 of each", len(w.co.requests), len(w.co.tokenKeys))
			}
			req := w.co.requests[1]
			object := req.GetPolicy().GetObject()
			draft, err := policydoc.ParseDraft(object)
			if err != nil {
				t.Fatal(err)
			}
			doc := draft.DraftDoc()
			if same, err := policy.Unchanged(head, doc); err != nil || same == tc.changes {
				t.Errorf("the policy is unchanged from the head = %v, %v, want %v", same, err, !tc.changes)
			}
			if doc.Version != 2 || doc.Previous != first.Hash || doc.Tenant != tenant {
				t.Errorf("the policy is version %d of %q after %q, want version 2 of %q after %q", doc.Version, doc.Tenant, doc.Previous, tenant, first.Hash)
			}
			wantList, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(object)))
			if err != nil || !bytes.Equal(wantList, req.GetKeylist().GetObject()) {
				t.Errorf("the key list is not the policy's: %v", err)
			}
			signerKey := signertest.PublicKey()
			for _, d := range []struct {
				namespace string
				entry     *commonv1.Entry
			}{{policydoc.Namespace, req.GetPolicy()}, {policydoc.KeyListNamespace, req.GetKeylist()}} {
				if len(d.entry.GetSigs()) != 1 {
					t.Fatalf("the %s has %d signatures, want 1", d.namespace, len(d.entry.GetSigs()))
				}
				if _, err := sshsig.Verify([]ssh.PublicKey{signerKey}, d.namespace, d.entry.GetObject(), d.entry.GetSigs()[0]); err != nil {
					t.Errorf("the signature in %s is not the helper's: %v", d.namespace, err)
				}
			}
			if want := ssh.FingerprintSHA256(w.read.PublicKey()); w.co.tokenKeys[1] != want {
				t.Errorf("the call token names %s, want the read key, %s", w.co.tokenKeys[1], want)
			}
			if s := w.state(t); s.Head == nil || s.Head.Version != 2 || s.Head.Hash != policydoc.Hash(object) {
				t.Errorf("the head after the publish is %+v", s.Head)
			}
			if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the saved pair is still there after the coordinator accepted it: %v", err)
			}
			if want := slices.Concat(firstAsked, []string{"sign-publish"}); !slices.Equal(w.asked(t), want) {
				t.Errorf("the helper was asked %v, want %v: the pair under 1 approval and no touch for the call", w.asked(t), want)
			}
			if !strings.Contains(w.out.String(), "This policy expires ") {
				t.Error("the owner was not shown the change before the signing")
			}
		})
	}
}

func TestLaterPublishShowsWhatWidensBeforeAnythingIsSigned(t *testing.T) {
	t.Parallel()
	one, two := emergencyKey(t), emergencyKey(t)
	tests := []struct {
		name      string
		head      string
		file      string
		republish bool
		shows     string
		marked    bool
		counted   string
	}{
		{"a new role", "", changedFile, false, `+ the role "deploy"`, true, "1 of the policy's changes widen access.\n"},
		{"a new expiry alone", "", "hosts: {}\n", true, "It changes nothing in the policy", false, ""},
		{"the same emergency keys in another order", "hosts: {}\nbreak_glass: [" + one + ", " + two + "]\n", "hosts: {}\nbreak_glass: [" + two + ", " + one + "]\n", false,
			"It changes only the order of entries, which grants nothing new.", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			w.writePolicy(t, cmp.Or(tc.head, "hosts: {}\n"))
			if err := w.publish(t); err != nil {
				t.Fatalf("the first publish: %v", err)
			}
			w.admin.In = strings.NewReader("n\n")
			w.helper.withoutBatches(t)
			w.writePolicy(t, tc.file)
			w.republish = tc.republish
			if err := w.publish(t); err == nil || !strings.Contains(err.Error(), "not confirmed") {
				t.Fatalf("publish = %v, want a refusal that the owner did not confirm", err)
			}
			if !strings.Contains(w.out.String(), tc.shows) {
				t.Errorf("the owner was shown %q, want it to say %q", w.out.String(), tc.shows)
			}
			if got := strings.Contains(w.out.String(), "(widens access)"); got != tc.marked {
				t.Errorf("the change is marked as widening access = %v, want %v", got, tc.marked)
			}
			if (tc.counted != "" && !strings.HasSuffix(w.out.String(), tc.counted+"Sign and publish this? [y/N] ")) || (tc.counted == "" && strings.Contains(w.out.String(), "of the policy's changes")) {
				t.Errorf("the owner was shown %q, want the count %q as the last line before the question", w.out.String(), tc.counted)
			}
			if want := slices.Concat(firstAsked, []string{"sign-publish"}); !slices.Equal(w.asked(t), want) || len(w.co.requests) != 1 {
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and the first publish's request alone", w.asked(t), len(w.co.requests), want)
			}
		})
	}
}

func withKeyOf(kind string) func(t *testing.T, w *world) {
	return func(t *testing.T, w *world) {
		t.Helper()
		w.setState(t, func(s *keys.State) {
			i := slices.IndexFunc(s.Keys, func(k keys.Key) bool { return k.Label == "mac" })
			s.Keys[i].Signer = signer.Config{Kind: kind, Path: "/nonexistent/mac"}
		})
	}
}

func TestTheTerminalAsksBeforeASignatureOnlyWhenNoExecHelperShowsIt(t *testing.T) {
	t.Parallel()
	later := func(prepares ...func(t *testing.T, w *world)) func(t *testing.T) *world {
		return func(t *testing.T) *world {
			t.Helper()
			w := publishedWorld(t)
			w.writePolicy(t, changedFile)
			for _, prepare := range prepares {
				prepare(t, w)
			}
			return w
		}
	}
	firstWorld := func(prepares ...func(t *testing.T, w *world)) func(t *testing.T) *world {
		return func(t *testing.T) *world {
			t.Helper()
			w := newWorld(t, "", nil)
			for _, prepare := range prepares {
				prepare(t, w)
			}
			return w
		}
	}
	noBatch := func(t *testing.T, w *world) { w.helper.withoutBatches(t) }
	noTerminal := func(_ *testing.T, w *world) { w.admin.Terminal = false }
	const (
		first, next = "The first policy:", "This policy expires "
		question    = "Sign and publish this? [y/N]"
		touchLine   = `Signing (this|the first) policy\.`
	)
	touch := regexp.MustCompile(touchLine)
	tests := []struct {
		name    string
		world   func(t *testing.T) *world
		answer  string
		shows   string
		asks    bool
		wantErr string
		signed  []string
	}{
		{"an exec helper that batches, for a later publish", later(), "", next, false, "", []string{"sign-publish"}},
		{"an exec helper that batches, with no terminal", later(noTerminal), "y\n", next, false, "", []string{"sign-publish"}},
		{"an exec helper that batches, for a first publish, which it approves before any recovery key signs", firstWorld(), "", first, false, "", []string{"sign-first-publish"}},
		{"an exec helper that answered unknown command to the first publish's batch, and a no", firstWorld(noBatch), "n\n", first, true, "not confirmed", []string{"sign-first-publish"}},
		{"an exec helper that answered unknown command to the first publish's batch, with no terminal", firstWorld(noBatch, noTerminal), "y\n", first, false, "needs a terminal", []string{"sign-first-publish"}},
		{"a file key, for a first publish", firstWorld(withKeyOf(signer.KindFile)), "n\n", first, true, "not confirmed", nil},
		{"an exec helper that answered unknown command to the batch, and a yes", later(noBatch), "y\n", next, true, "", []string{"sign-publish", "sign", "sign"}},
		{"an exec helper that answered unknown command to the batch, with no terminal", later(noBatch, noTerminal), "y\n", next, false, "needs a terminal", []string{"sign-publish"}},
		{"a file key", later(withKeyOf(signer.KindFile)), "n\n", next, true, "not confirmed", nil},
		{"a file key, with no terminal", later(withKeyOf(signer.KindFile), noTerminal), "y\n", "", false, "needs a terminal", nil},
		{"an sk key", later(withKeyOf(signer.KindSK)), "n\n", next, true, "not confirmed", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := tc.world(t)
			before, stdout, stderr := len(w.asked(t)), &bytes.Buffer{}, &bytes.Buffer{}
			w.admin.Out, w.admin.Err, w.admin.In = stdout, stderr, strings.NewReader(tc.answer)
			err := w.publish(t)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("publish = %v, want an error that says %q\n%s", err, tc.wantErr, stderr)
			}
			if asked := strings.Contains(stderr.String(), question); asked != tc.asks {
				t.Errorf("the terminal asked = %v, want %v\n%s", asked, tc.asks, stderr)
			}
			if tc.shows != "" && (!strings.Contains(stderr.String(), tc.shows) || strings.Contains(stdout.String(), tc.shows)) {
				t.Errorf("stderr shows %q = %v and stdout shows it = %v, want the diff on stderr alone", tc.shows, strings.Contains(stderr.String(), tc.shows), strings.Contains(stdout.String(), tc.shows))
			}
			if at := strings.Index(stderr.String(), question); at >= 0 {
				before, after := stderr.String()[:at], stderr.String()[at:]
				if !strings.Contains(before, tc.shows) || touch.MatchString(before) {
					t.Errorf("before the question the owner read %q, want the diff and no touch notice", before)
				}
				if tc.wantErr == "" && !touch.MatchString(after) {
					t.Errorf("after a yes the owner read %q, want the touch notice", after)
				}
			}
			if got := w.asked(t)[before:]; !slices.Equal(got, tc.signed) {
				t.Errorf("the helper was asked %v, want %v", got, tc.signed)
			}
		})
	}
}

func keyLineOf(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func emergencyKey(t *testing.T) string { return `"` + keyLineOf(t) + `"` }

var hostHeldAsked = slices.Concat(firstAsked, []string{"sign-publish"})

func hostHeldFile(key, extra string) string {
	return "hosts: {web1: {}}\nroutine_sync_hours: 24\n" + extra + "delegations:\n  web1: {keys: [" + strconv.Quote(key) + "], quorum: 1, expires: 2030-01-01T00:00:00Z, scope: {hosts: [web1], kinds: [cert]}, host: web1}\n"
}

func withAnAgent(t *testing.T) string { return "agents:\n  bot: {key: " + keyLineOf(t) + "}\n" }

func (w *world) recordDelegateKey(t *testing.T, key string) {
	t.Helper()
	store := w.hostStore(t)
	web1, ok := store["web1"]
	if !ok {
		web1 = hosts.Host{Key: keyLineOf(t), ReportKey: keyLineOf(t), Pin: hosts.PinFirstUse, EnrolledAt: 1}
	}
	web1.DelegateKey = key
	store["web1"] = web1
	if err := hosts.Save(w.paths.Owner, store); err != nil {
		t.Fatal(err)
	}
}

func hostHeldWorld(t *testing.T) (w *world, key string) {
	t.Helper()
	w = publishedWorld(t)
	narrowing, sync := keyLineOf(t), keyLineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	key = lineOf(p256Key(t))
	w.recordDelegateKey(t, key)
	if _, err := w.publishFile(t, hostHeldFile(key, "")); err != nil {
		t.Fatalf("the publish that gives web1 its delegation: %v", err)
	}
	w.admin.In = strings.NewReader("y\n")
	return w, key
}

func hostHeldKeptWorld(t *testing.T) *world {
	t.Helper()
	w, key := hostHeldWorld(t)
	w.writePolicy(t, hostHeldFile(key, withAnAgent(t)))
	w.co.downPublish.Store(true)
	if err := w.publish(t); err == nil {
		t.Fatal("the 3rd publish succeeded against a coordinator that refuses to take a policy")
	}
	w.co.downPublish.Store(false)
	w.admin.In = strings.NewReader("n\n")
	return w
}

func TestAPublishKeepsAHostDelegationOnlyWhereTheRecordOrTheHeadAllowsIt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		build func(t *testing.T) (w *world, key string)
		store func(t *testing.T, w *world)
		file  func(t *testing.T, key string) string
	}{
		{"an agent is added by the device that recorded the key", hostHeldWorld, func(*testing.T, *world) {},
			func(t *testing.T, key string) string { return hostHeldFile(key, withAnAgent(t)) }},
		{"an agent is added by a device whose record has no delegate key", hostHeldWorld, func(t *testing.T, w *world) { w.recordDelegateKey(t, "") },
			func(t *testing.T, key string) string { return hostHeldFile(key, withAnAgent(t)) }},
		{"a store that the previous binary wrote, and a file with no host delegation", func(t *testing.T) (*world, string) {
			w := publishedWorld(t)
			narrowing, sync := keyLineOf(t), keyLineOf(t)
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
			return w, ""
		}, func(t *testing.T, w *world) { w.recordDelegateKey(t, "") },
			func(*testing.T, string) string { return "hosts: {web1: {}}\nroutine_sync_hours: 24\n" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, key := tc.build(t)
			tc.store(t, w)
			was, had := w.headDoc(t).Delegations.Get("web1")
			if _, err := w.publishFile(t, tc.file(t, key)); err != nil {
				t.Fatalf("publish: %v", err)
			}
			now, held := w.headDoc(t).Delegations.Get("web1")
			switch {
			case !had && held:
				t.Errorf("the head gained the delegation web1, which no file gave it")
			case had && (!held || now.Host != "web1" || !reflect.DeepEqual(was, now)):
				t.Errorf("the new head's delegation web1 is %+v, want %+v, held by web1", now, was)
			}
		})
	}
}

func TestNothingToPublishSignsAndSendsNothing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		expired bool
		want    []string
	}{
		{"a head that is current", false, []string{"Nothing to publish"}},
		{"a head that has expired", true, []string{"expired at", "tilism publish --republish"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t)
			if tc.expired {
				w.admin.Now = func() time.Time { return time.Now().Add(2 * DefaultLife) }
				w.co.now = w.admin.Now
			}
			before := w.state(t)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish: %v", err)
			}
			for _, s := range tc.want {
				if !strings.Contains(w.out.String(), s) {
					t.Errorf("the output is %q, want it to say %q", w.out.String(), s)
				}
			}
			if strings.Contains(w.out.String(), "Nothing to publish") == tc.expired {
				t.Errorf("the output is %q, and %q is what only a current head gets", w.out.String(), "Nothing to publish")
			}
			if len(w.co.requests) != 1 || !slices.Equal(w.asked(t), firstAsked) || !reflect.DeepEqual(w.state(t), before) {
				t.Errorf("the coordinator took %d requests and the helper was asked %v, want the first publish's alone, and the state unchanged", len(w.co.requests), w.asked(t))
			}
		})
	}
}

func (w *world) sign(t *testing.T, namespace string, msg []byte) []byte {
	t.Helper()
	sig, err := w.trySign(t.Context(), namespace, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (w *world) trySign(ctx context.Context, namespace string, msg []byte) ([]byte, error) {
	s, err := keys.Load(w.paths.Owner)
	if err != nil {
		return nil, err
	}
	g, err := w.admin.SigningGate(ctx, s)
	if err != nil {
		return nil, err
	}
	if err := g.Register(namespace, msg); err != nil {
		return nil, err
	}
	return sshsig.Sign(g, namespace, msg)
}

func (w *world) followerRecord(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, localstate.FollowerFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return raw
}

func (w *world) setState(t *testing.T, change func(*keys.State)) {
	t.Helper()
	s := w.state(t)
	change(&s)
	if err := keys.Save(w.paths.Owner, s); err != nil {
		t.Fatal(err)
	}
}

func (w *world) phonePublishes(t *testing.T, edit func(*policydoc.Doc)) policydoc.Doc {
	t.Helper()
	return w.nextPolicy(t, edit, false)
}

func (w *world) nextPolicy(t *testing.T, edit func(*policydoc.Doc), cosigned bool) policydoc.Doc {
	t.Helper()
	var cosign func(raw []byte) []byte
	if cosigned {
		cosign = func(raw []byte) []byte { return w.sign(t, policydoc.Namespace, raw) }
	}
	doc, err := w.tryNextPolicy(edit, cosign)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// tryNextPolicy is [world.nextPolicy] with its error returned, for a caller that runs off the test goroutine, where t.Fatal may not be called.
func (w *world) tryNextPolicy(edit func(*policydoc.Doc), cosign func(raw []byte) []byte) (policydoc.Doc, error) {
	head, err := w.tryHeadDoc()
	if err != nil {
		return policydoc.Doc{}, err
	}
	doc := head
	doc.Previous, doc.Version = policydoc.Hash(w.co.head.GetObject()), doc.Version+1
	edit(&doc)
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		return policydoc.Doc{}, err
	}
	signers, beside := []ssh.Signer{w.phone}, []ssh.PublicKey{w.phone.PublicKey()}
	if cosign != nil {
		beside = append(beside, signertest.PublicKey())
	}
	if w.backupPub != nil && w.backupSigns(head, doc, beside) {
		backup, err := w.tryBackupSigner()
		if err != nil {
			return policydoc.Doc{}, err
		}
		signers = append(signers, backup)
	}
	var sigs [][]byte
	var signed []ssh.PublicKey
	for _, s := range signers {
		sig, err := sshsig.Sign(s, policydoc.Namespace, raw)
		if err != nil {
			return policydoc.Doc{}, err
		}
		sigs, signed = append(sigs, sig), append(signed, s.PublicKey())
	}
	switch {
	case cosign != nil:
		sigs = append(sigs, cosign(raw))
	case changes.Missing(head, doc, 0, signed) == 0 && policydoc.Shortfall(head, doc, signed) != nil:
		sig, err := w.trySign(context.Background(), policydoc.Namespace, raw)
		if err != nil {
			return policydoc.Doc{}, err
		}
		sigs = append(sigs, sig)
	}
	w.co.put(doc.Version, &commonv1.Entry{Object: raw, Sigs: sigs})
	return doc, nil
}

func (w *world) backupSigns(head, doc policydoc.Doc, beside []ssh.PublicKey) bool {
	var short *policydoc.ShortError
	backup := lineOf(w.backupPub)
	return errors.As(policydoc.Shortfall(head, doc, beside), &short) && short.Count == 2 &&
		slices.ContainsFunc(head.RecoveryKeys(), func(k string) bool { return names.SameKey(k, backup) })
}

func (w *world) tryBackupSigner() (ssh.Signer, error) {
	raw, err := os.ReadFile(w.backupFile)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKeyWithPassphrase(raw, []byte(backupPassphrase))
}

func (w *world) follow(t *testing.T) {
	t.Helper()
	if err := w.publish(t); err != nil {
		t.Fatalf("following the head: %v", err)
	}
}

func (w *world) savedPair(t *testing.T) *ownerv1.PublishPolicyRequest {
	t.Helper()
	kept, err := changes.Read(t.Context(), filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
	if err != nil {
		t.Fatal(err)
	}
	return kept.Pair
}

func (w *world) keepPair(t *testing.T, req *ownerv1.PublishPolicyRequest) {
	t.Helper()
	var raw bytes.Buffer
	if err := wire.Codec().MarshalWrite(t.Context(), &raw, req); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.PendingPublishFile), raw.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) breakSaves() error {
	file := filepath.Join(w.paths.Owner, localstate.StateFile)
	if err := os.Rename(file, file+".kept"); err != nil {
		return err
	}
	return os.Mkdir(file, 0o700)
}

func (w *world) mendSaves() error {
	file := filepath.Join(w.paths.Owner, localstate.StateFile)
	if err := os.Remove(file); err != nil {
		return err
	}
	return os.Rename(file+".kept", file)
}

func TestLaterPublishRefusals(t *testing.T) {
	t.Parallel()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	breakGlass, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	later := slices.Concat(firstAsked, []string{"sign-publish"})
	tests := []struct {
		name     string
		failed   bool
		build    func(t *testing.T) *world
		prepare  func(t *testing.T, w *world)
		want     []string
		wantErr  error
		notErr   error
		asked    []string
		requests int
		saved    bool
		follows  bool
	}{
		{name: "a head served with other bytes at a version that the follower holds", prepare: func(t *testing.T, w *world) {
			w.follow(t)
			w.forkHead(t)
		}, wantErr: policydoc.ErrChain, want: []string{"can't be followed", "another document as version 1"}, asked: firstAsked, requests: 1},
		{name: "a coordinator that withholds the version that this device published last", prepare: func(t *testing.T, w *world) {
			w.publishSecond(t)
			delete(w.co.stored, 2)
			w.co.head = w.co.stored[1]
		}, wantErr: policydoc.ErrChain, want: []string{"serves version 1 as its head", "recorded version 2", "nothing was signed"}, asked: later, requests: 2},
		{name: "a coordinator that serves another document than the one that this device published last", prepare: func(t *testing.T, w *world) {
			w.publishSecond(t)
			w.forkHead(t)
		}, wantErr: policydoc.ErrChain, want: []string{"another document as version 2", "recorded", "nothing was signed"}, asked: later, requests: 2, follows: true},
		{name: "a state that records another head than the one that the coordinator holds, with no record yet", prepare: func(t *testing.T, w *world) {
			w.dropFollowerRecord(t)
			w.setState(t, func(s *keys.State) { s.Head.Hash = policydoc.Hash([]byte("a policy that this device recorded")) })
		}, wantErr: policydoc.ErrChain, want: []string{"can't be followed", "the anchor names"}, asked: firstAsked, requests: 1},
		{name: "a state whose keys did not sign the head that it records, with no record yet", prepare: func(t *testing.T, w *world) {
			w.dropFollowerRecord(t)
			w.setState(t, func(s *keys.State) { s.Keys[1].Pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(breakGlass))) })
		}, wantErr: sshsig.ErrUntrustedKey, want: []string{"can't be followed"}, asked: firstAsked, requests: 1},
		{name: "a coordinator that cannot be asked for its head", prepare: func(_ *testing.T, w *world) { w.co.down.Store(true) },
			want: []string{"could not be asked for policy version 1", "nothing was signed"}, asked: firstAsked, requests: 1},
		{name: "a file that names a server, when the coordinator cannot give its keys", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\n")
		}, want: []string{"could not be fetched", "nothing was signed"}, asked: firstAsked, requests: 1},
		{name: "a coordinator whose error carries control characters", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\n")
			says := "\x1b[2J" + strings.Repeat("x", 300)
			w.co.coordKeysSays.Store(&says)
		}, want: []string{"could not be fetched", `unavailable: "\x1b[2J` + strings.Repeat("x", 252) + `"... (304 bytes)`}, asked: firstAsked, requests: 1},
		{name: "a coordinator whose status line carries control characters", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\n")
			reason := "Bad \x1b[2JGateway"
			w.co.coordKeysStatus.Store(&reason)
		}, want: []string{"could not be fetched", `unavailable: "502 Bad \x1b[2JGateway"`}, asked: firstAsked, requests: 1},
		{name: "a file with a finding that names a server is refused on its finding, with no call for keys", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\nbogus: 1\n")
		}, want: []string{"the file has errors", "nothing was signed"}, asked: firstAsked, requests: 1},
		{name: "a coordinator whose keys are not keys", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\n")
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{"junk"}})
		}, want: []string{"could not be fetched", "sync key 0", "nothing was signed"}, asked: firstAsked, requests: 1},
		{name: "a coordinator that gives no narrowing or sync key for a server", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {web1: {}}\n")
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{})
		}, want: []string{"gave no narrowing or sync key", "nothing was signed"}, asked: firstAsked, requests: 1},
		{name: "a state that asks for every admin key of a head that is not so", prepare: func(t *testing.T, w *world) {
			w.phonePublishes(t, func(d *policydoc.Doc) { withoutAdmin(d, "backup-1"); withoutAdmin(d, "backup-2") })
			w.follow(t)
			w.setState(t, func(s *keys.State) { s.Require = 2 })
			w.writePolicy(t, changedFile)
		}, wantErr: keys.ErrAllKeys, want: []string{"nothing was signed", "tilism key add"}, asked: firstAsked, requests: 1, follows: true},
		{name: "a call token that the coordinator refuses keeps the saved pair and says that a new run sends it with a new token", failed: true, prepare: func(_ *testing.T, w *world) { w.co.deny.Store(true) },
			want: []string{"refused the call token", "tilism publish sends it again with a new token"}, asked: later, requests: 1, saved: true},
		{name: "a saved pair that expired", failed: true, prepare: func(_ *testing.T, w *world) {
			w.admin.Now = func() time.Time { return time.Now().Add(2 * DefaultLife) }
			w.co.now = w.admin.Now
		}, wantErr: policydoc.ErrExpired, want: []string{"can't be sent", "tilism change cancel c-"}, asked: later, requests: 1, saved: true},
		{name: "a kept change that waits for more keys, and expired", prepare: func(t *testing.T, w *world) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
			w.follow(t)
			w.life = MinLife
			w.keepAWaitingChange(t)
			w.admin.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
			w.co.now = w.admin.Now
		}, wantErr: policydoc.ErrExpired, want: []string{"can't be sent", "tilism change cancel c-"}, asked: later, requests: 1, saved: true},
		{name: "a kept change that waits for more keys, beside the policy that another device published after the same head", prepare: func(t *testing.T, w *world) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
			w.follow(t)
			w.keepAWaitingChange(t)
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		}, wantErr: policydoc.ErrChain, want: []string{"can't be sent", "tilism change cancel c-"}, asked: later, requests: 1, saved: true, follows: true},
		{name: "a kept change of another layout", failed: true, prepare: func(t *testing.T, w *world) { w.rewriteStore(t, `{"v":1,`, `{"v":2,`) },
			wantErr: changes.ErrFormat, want: []string{localstate.PendingPublishFile, "layout 2"}, asked: later, requests: 1, saved: true},
		{name: "a kept change with a key that this version does not know", failed: true, prepare: func(t *testing.T, w *world) { w.rewriteStore(t, `{"v":1,`, `{"v":1,"extra":1,`) },
			wantErr: changes.ErrFormat, want: []string{localstate.PendingPublishFile}, asked: later, requests: 1, saved: true},
		{name: "a saved pair that does not follow the head", failed: true, prepare: func(t *testing.T, w *world) {
			file := filepath.Join(w.paths.Owner, localstate.PendingPublishFile)
			stale, err := os.ReadFile(file) //nolint:gosec // G304: a fixed name in the test's owner state directory
			if err != nil {
				t.Fatal(err)
			}
			if err := w.publish(t); err != nil {
				t.Fatalf("sending the saved pair: %v", err)
			}
			w.writePolicy(t, "hosts: {}\nroles:\n  deploy: {account: deploy}\n  ops: {account: ops}\n")
			w.admin.In = strings.NewReader("y\n")
			if err := w.publish(t); err != nil {
				t.Fatalf("the policy after the saved pair: %v", err)
			}
			if err := os.WriteFile(file, stale, 0o600); err != nil { //nolint:gosec // G703: the same fixed name
				t.Fatal(err)
			}
		}, wantErr: policydoc.ErrChain, want: []string{"can't be sent", "tilism change cancel c-"}, asked: slices.Concat(later, []string{"sign-publish"}), requests: 3, saved: true, follows: true},
		{name: "a saved pair beside the policy that another device published after the same head", failed: true, prepare: func(t *testing.T, w *world) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		}, wantErr: policydoc.ErrChain, want: []string{"can't be sent", "tilism change cancel c-"}, asked: later, requests: 1, saved: true, follows: true},
		{name: "a saved pair whose key list is another policy's", failed: true, prepare: func(t *testing.T, w *world) {
			req := w.savedPair(t)
			req.Keylist = w.co.requests[0].GetKeylist()
			w.keepPair(t, req)
		}, want: []string{"can't be sent", "key list of its policy"}, asked: later, requests: 1, saved: true},
		{name: "a saved pair that the owner state no longer makes", failed: true, prepare: func(t *testing.T, w *world) {
			w.setState(t, func(s *keys.State) {
				s.Keys = append(s.Keys, keys.Key{Label: "added", Pub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(breakGlass))), Storage: "device", Kind: "device", Staged: true})
			})
		}, wantErr: policy.ErrNotCurrent, want: []string{"can't be sent", "tilism change cancel c-"}, asked: later, requests: 1, saved: true},
		{name: "a file that gives a host's delegation another key than the one that this device recorded", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, hostHeldFile(lineOf(p256Key(t)), ""))
		}, build: func(t *testing.T) *world { w, _ := hostHeldWorld(t); return w },
			wantErr: policy.ErrHostDelegation, want: []string{"nothing was signed", "recorded"}, asked: hostHeldAsked, requests: 2, follows: true},
		{name: "a hosts.json that does not decode", prepare: func(t *testing.T, w *world) {
			w.writePolicy(t, "hosts: {}\n")
			if err := os.WriteFile(filepath.Join(w.paths.Owner, hosts.File), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, build: func(t *testing.T) *world { w, _ := hostHeldWorld(t); return w },
			notErr: policy.ErrHostDelegation, want: []string{"nothing was signed", "hosts.json could not be read"}, asked: hostHeldAsked, requests: 2, follows: true},
		{name: "a saved pair whose host delegation no longer has the key that this device recorded", prepare: func(t *testing.T, w *world) {
			w.recordDelegateKey(t, lineOf(p256Key(t)))
		}, build: hostHeldKeptWorld,
			wantErr: policy.ErrHostDelegation, want: []string{"can't be sent", "recorded"}, asked: slices.Concat(hostHeldAsked, []string{"sign-publish"}), requests: 2, saved: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var w *world
			switch {
			case tc.build != nil:
				w = tc.build(t)
			case tc.failed:
				w = failedLaterWorld(t)
			default:
				w = publishedWorld(t)
			}
			tc.prepare(t, w)
			before, record := w.state(t), w.followerRecord(t)
			err := w.publish(t)
			if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (tc.notErr != nil && errors.Is(err, tc.notErr)) {
				t.Fatalf("publish = %v, want an error wrapping %v and not %v", err, tc.wantErr, tc.notErr)
			}
			for _, s := range tc.want {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error is %q, want it to say %q", err, s)
				}
			}
			after := w.state(t)
			if tc.follows {
				before.Head = after.Head
			}
			_, statErr := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile))
			switch {
			case !slices.Equal(w.asked(t), tc.asked) || len(w.co.requests) != tc.requests:
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and %d", w.asked(t), len(w.co.requests), tc.asked, tc.requests)
			case (statErr == nil) != tc.saved:
				t.Errorf("the saved pair exists = %v, want %v", statErr == nil, tc.saved)
			case !reflect.DeepEqual(after, before):
				t.Error("a refusal changed the state")
			case record != nil && !tc.follows && !bytes.Equal(w.followerRecord(t), record):
				t.Error("a refusal changed the follower's record")
			}
		})
	}
}

func TestAFailedLaterUploadSendsTheSavedPairWithANewToken(t *testing.T) {
	t.Parallel()
	w := failedLaterWorld(t)
	if err := w.publish(t); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if want := slices.Concat(firstAsked, []string{"sign-publish"}); !slices.Equal(w.asked(t), want) {
		t.Errorf("the helper was asked %v, want %v: the pair once, and no helper call for the attempts", w.asked(t), want)
	}
	if s := w.state(t); len(w.co.requests) != 2 || s.Head == nil || s.Head.Version != 2 {
		t.Errorf("the coordinator took %d requests, and the head is %+v", len(w.co.requests), s.Head)
	}
}

func TestASavedLaterPairThatNamesAServerIsSentAgainWithTheCoordinatorsKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		kept    func(t *testing.T, w *world)
		wantErr string
		sent    int
	}{
		{"a change of this build", func(*testing.T, *world) {}, "", 1},
		{"a file of the previous binary", func(t *testing.T, w *world) { w.keepPair(t, w.savedPair(t)) }, "got no access rules", 0},
		{"a document that names another server than its own", func(t *testing.T, w *world) { w.relabelFirstGrants(t) }, "labels a set of access rules for server web9", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			line, sync := keyLineOf(t), keyLineOf(t)
			w := publishedWorld(t)
			w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &line})
			w.writePolicy(t, "hosts: {web1: {}}\nroutine_sync_hours: 24\n")
			w.co.downPublish.Store(true)
			err := w.publish(t)
			if _, statErr := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); err == nil || statErr != nil {
				t.Fatalf("the publish against a coordinator that refuses to take a policy = %v, and the saved pair is %v, want a failure that kept the pair", err, statErr)
			}
			w.co.downPublish.Store(false)
			tc.kept(t, w)
			err = w.publish(t)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("the retry = %v, want %q", err, tc.wantErr)
			}
			if len(w.co.grants) != tc.sent || (tc.sent == 1 && strings.Contains(w.out.String(), "got no access rules")) {
				t.Errorf("the coordinator took %d grants documents, want %d, and the owner was told %q", len(w.co.grants), tc.sent, w.out.String())
			}
			doc := w.headDoc(t)
			if tc.wantErr == "labels a set of access rules for server web9" {
				if doc.Version != 1 {
					t.Errorf("the head is version %d, want 1: a change that could not be sent whole sends nothing", doc.Version)
				}
				return
			}
			var gotSync []string
			for _, k := range doc.SyncKeys.All() {
				gotSync = append(gotSync, k)
			}
			if doc.NarrowingKey != line || !slices.Equal(gotSync, []string{sync}) || doc.Version != 2 {
				t.Errorf("the head is version %d with narrowing key %q and sync keys %q, want version 2 with %q and [%q]", doc.Version, doc.NarrowingKey, gotSync, line, sync)
			}
			for _, key := range []struct{ role, line string }{{"narrowing", line}, {"sync", sync}} {
				parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key.line))
				if err != nil {
					t.Fatal(err)
				}
				if want := "the coordination service's " + key.role + " key " + ssh.FingerprintSHA256(parsed); !strings.Contains(w.out.String(), want) {
					t.Errorf("the owner was shown %q, want it to say %q", w.out.String(), want)
				}
			}
		})
	}
}

func TestAPublishThatTheCoordinatorStoredAndThisDeviceNeverRecordedIsRecordedFromTheSavedPair(t *testing.T) {
	t.Parallel()
	lost := func(*world) error { return errors.New("the answer is lost") }
	tests := []struct {
		name   string
		first  bool
		lose   func(w *world) error
		mend   func(t *testing.T, w *world) error
		failed string
		says   string
	}{
		{"a later policy whose answer was lost", false, lost, nil, "could not be sent", "already holds"},
		{"a later policy whose state could not be saved", false, (*world).breakSaves, func(_ *testing.T, w *world) error { return w.mendSaves() }, "could not record it", "already holds"},
		{"a first policy whose answer was lost", true, lost, nil, "could not be sent", "Published your policy."},
		{"a later policy that lapsed after the follower recorded it", false, lost, func(t *testing.T, w *world) error {
			w.followerAdvancesAlone(t)
			w.admin.Now = func() time.Time { return time.Now().Add(2 * DefaultLife) }
			w.co.now = w.admin.Now
			return nil
		}, "could not be sent", "tilism publish --republish"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, "", nil)
			if !tc.first {
				w = publishedWorld(t)
				w.writePolicy(t, changedFile)
			}
			hook := func() error { return tc.lose(w) }
			w.co.afterStore.Store(&hook)
			if err := w.publish(t); err == nil || !strings.Contains(err.Error(), tc.failed) {
				t.Fatalf("the publish whose answer was lost = %v, want an error saying %q", err, tc.failed)
			}
			w.co.afterStore.Store(nil)
			if tc.mend != nil {
				if err := tc.mend(t, w); err != nil {
					t.Fatal(err)
				}
			}
			stored, askedBefore, requestsBefore := w.co.head, w.asked(t), len(w.co.requests)
			if s := w.state(t); s.Head != nil && s.Head.Hash == policydoc.Hash(stored.GetObject()) {
				t.Fatal("the lost publish was recorded, so the retry has nothing to recover")
			}
			if err := w.publish(t); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			wantAsked, wantRequests := askedBefore, requestsBefore
			if tc.first {
				wantRequests++
			}
			if s := w.state(t); s.Head == nil || s.Head.Hash != policydoc.Hash(stored.GetObject()) || s.Head.Version != w.headDoc(t).Version {
				t.Errorf("the head after the retry is %+v, want the policy that the coordinator stored", s.Head)
			}
			if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the saved pair is still there after the policy was recorded: %v", err)
			}
			if !slices.Equal(w.asked(t), wantAsked) || len(w.co.requests) != wantRequests {
				t.Errorf("the helper was asked %v and the coordinator took %d requests, want %v and %d", w.asked(t), len(w.co.requests), wantAsked, wantRequests)
			}
			if !strings.Contains(w.out.String(), tc.says) {
				t.Errorf("the output does not say %q", tc.says)
			}
		})
	}
}

func TestASavedPairThatIsAlreadyTheHeadIsRemovedAndThePublishGoesOn(t *testing.T) {
	t.Parallel()
	w := publishedWorld(t)
	w.keepPair(t, w.co.requests[0])
	headVersion := w.state(t).Head.Version
	w.writePolicy(t, changedFile)
	if err := w.publish(t); err != nil {
		t.Fatalf("the publish after the stale pair: %v", err)
	}
	if s := w.state(t); s.Head == nil || s.Head.Version != headVersion+1 {
		t.Errorf("the head after the publish is %+v, want version %d", s.Head, headVersion+1)
	}
	if _, err := os.Stat(filepath.Join(w.paths.Owner, localstate.PendingPublishFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stale pair is still there: %v", err)
	}
	if !strings.Contains(w.out.String(), "is your published policy") {
		t.Error("the output does not say that the stale pair was removed")
	}
}
