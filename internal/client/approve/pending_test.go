package approve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc/jsondoctest"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const goodID = "fedcba9876543210fedcba9876543210"

var forms = []struct {
	name string
	json bool
}{{"text", false}, {"json", true}}

func (w *world) pending(asJSON bool) string {
	w.t.Helper()
	w.out.Reset()
	if err := (Approver{Admin: w.admin, Verifier: w.verifier, JSON: asJSON}).Pending(w.t.Context()); err != nil {
		w.t.Fatalf("pending: %v", err)
	}
	return w.out.String()
}

func (w *world) pendingDoc() decodedListing {
	w.t.Helper()
	var l decodedListing
	if err := json.Unmarshal([]byte(w.pending(true)), &l); err != nil {
		w.t.Fatalf("pending --json is not 1 JSON document: %v", err)
	}
	return l
}

type decodedListing struct {
	listing
	Waiting []shownRequest `json:"waiting"`
}

func TestPendingWithALockedReadKeyPrintsNothingAndCallsNoService(t *testing.T) {
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			w := newWorld(t)
			w.admin.Terminal = false
			session, err := os.MkdirTemp("", "k") //nolint:usetesting // t.TempDir() can pass the limit of a unix socket's path
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(session) })
			base := w.admin.Getenv
			w.admin.Getenv = func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return session
				}
				return base(k)
			}
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			s.ReadKeyStore = "passphrase"
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			err = (Approver{Admin: w.admin, Verifier: w.verifier, JSON: form.json}).Pending(t.Context())
			if !errors.Is(err, keys.ErrReadKeyLocked) || w.out.Len() != 0 || w.co.lists != 0 {
				t.Errorf("pending = %v, stdout %q after %d listings, want ErrReadKeyLocked, nothing printed and no listing", err, w.out.String(), w.co.lists)
			}
		})
	}
}

func TestPendingShowsNoFieldOfADocumentThatFailsItsCheck(t *testing.T) {
	bad := func(r *agentdoc.Request) { r.Account, r.Host, r.Reason = "mallory", "s2", "pwn the host" }
	tests := []struct {
		name   string
		signer int
		mutate func(*agentdoc.Request)
		says   string
		why    string
	}{
		{"no agent of the policy signed it", 2, bad, "no agent of your policy signed it", "no-agent"},
		{"it is 901 seconds old", 1, func(r *agentdoc.Request) { bad(r); r.TS = epochTS - 901 }, "outside the 900-second window", "outside-window"},
		{"it is 31 seconds from the future", 1, func(r *agentdoc.Request) { bad(r); r.TS = epochTS + 31 }, "outside the 900-second window", "outside-window"},
		{"its reason holds a control character", 1, func(r *agentdoc.Request) { bad(r); r.Reason = "pwn\x1b[2Jthe host" }, "no agent of your policy signed it", "no-agent"},
	}
	for _, tc := range tests {
		for _, form := range forms {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				w := newWorld(t)
				w.co.list(
					request(t, edSigner(tc.signer), tc.mutate),
					request(t, edSigner(1), func(r *agentdoc.Request) { r.ID, r.Reason = goodID, "restart nginx" }),
				)
				screen := w.pending(form.json)
				if form.json {
					var l decodedListing
					if err := json.Unmarshal([]byte(screen), &l); err != nil {
						t.Fatalf("pending --json is not 1 JSON document: %v", err)
					}
					if !slices.Equal(l.NotShown, []hiddenDoc{{1, tc.why}}) || len(l.Waiting) != 1 || l.Waiting[0].ID != "r-"+goodID {
						t.Errorf("not_shown = %v and waiting = %v, want document 1 as %q and only r-%s waiting", l.NotShown, l.Waiting, tc.why, goodID)
					}
				} else {
					for _, want := range []string{tc.says, "document 1 of the listing", "r-" + goodID, `"restart nginx"`} {
						if !strings.Contains(screen, want) {
							t.Errorf("the screen lacks %q:\n%s", want, screen)
						}
					}
				}
				for _, field := range []string{"r-" + reqID, "mallory", "s2", "pwn", "\x1b", "u001b"} {
					if strings.Contains(screen, field) {
						t.Errorf("the screen shows %q of a document that failed its check:\n%s", field, screen)
					}
				}
			})
		}
	}
}

func TestPendingQuotesWhatAnAgentSaid(t *testing.T) {
	const said, ran = `the "db" is down \o/`, `systemctl restart "db"`
	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.list(request(t, edSigner(1), func(r *agentdoc.Request) { r.Reason, r.Command = said, ran }))
			if form.json {
				got := w.pendingDoc().Waiting
				if len(got) != 1 || got[0].Reason != policy.Verbatim(said) || got[0].Command != policy.Verbatim(ran) {
					t.Errorf("waiting = %+v, want the reason and the command as policy.Verbatim quotes them", got)
				}
				return
			}
			screen := w.pending(false)
			for _, want := range []string{`reason   "the \"db\" is down \\o/"`, `command  "systemctl restart \"db\""`, `asks to log in as "deploy" on "s1" for 600 seconds`} {
				if !strings.Contains(screen, want) {
					t.Errorf("the screen lacks %q:\n%s", want, screen)
				}
			}
		})
	}
}

// ciToken is the job token of the listed request, which no output may hold.
const ciToken = "ci-job-token_0123456789.abcdef" //nolint:gosec // G101: a made-up value that no CI system honours

func TestPendingJSONMatchesTheExamplesOfJSONMd(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism pending --json`")
	if len(examples) != 3 {
		t.Fatalf("the pending --json section holds %d json examples, want the full one, the empty one and the removed one of rule 12", len(examples))
	}
	tests := []struct {
		name  string
		block int
		setup func(*testing.T, *world)
	}{
		{"the full listing", 0, func(t *testing.T, w *world) {
			w.co.list(request(t, edSigner(1), nil))
			w.co.downApprove.Store(true)
			if err := w.approve(reqID, "y\n", false); err == nil {
				t.Fatal("approve succeeded with the service down, so no certificate waits to be sent")
			}
			w.co.paged(2)
			w.co.list(
				request(t, edSigner(1), func(r *agentdoc.Request) {
					r.ID, r.Account, r.Command, r.CIToken, r.Reason = goodID, "root", "systemctl restart nginx", ciToken, "restart nginx"
				}),
				request(t, edSigner(2), nil),
				request(t, edSigner(1), nil),
			)
		}},
		{"a listing with nothing in it", 1, func(*testing.T, *world) {}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.setup(t, w)
			got := w.pending(true)
			if want := examples[tc.block]; want != got {
				t.Errorf("pending --json printed\n%s\nand the example of cmd/tilism/JSON.md is\n%s", got, want)
			}
			if strings.Contains(got, ciToken) {
				t.Error("pending --json holds the CI token of a request, which is a secret and no fact of the listing")
			}
		})
	}
}

func TestPendingEndsAtTheRemovedStopOnlyForAnErrorBodyThatSaysRemoved(t *testing.T) {
	examples := jsondoctest.Examples(t, "`tilism pending --json`")
	tests := []struct {
		name    string
		answer  rawAnswer
		removed bool
	}{
		{"the service's removed answer", rawAnswer{http.StatusForbidden, `{"code":"permission_denied","message":"Removed"}`}, true},
		{"a gateway's 403 whose body has no code", rawAnswer{http.StatusForbidden, `{"message":"Removed"}`}, false},
		{"an unauthenticated refusal", rawAnswer{http.StatusUnauthorized, `{"code":"unauthenticated","message":"bad token"}`}, false},
	}
	for _, tc := range tests {
		for _, form := range forms {
			t.Run(tc.name+", "+form.name, func(t *testing.T) {
				w := newWorld(t)
				w.pending(true)
				before := w.ownerFiles()
				w.co.raw.Store(&tc.answer)
				w.out.Reset()
				err := (Approver{Admin: w.admin, Verifier: w.verifier, JSON: form.json}).Pending(t.Context())
				wantOut := ""
				if tc.removed && form.json {
					wantOut = examples[2]
				}
				if err == nil || (err.Error() == coordinator.ErrRemoved.Error()) != tc.removed || w.out.String() != wantOut {
					t.Errorf("pending = %v and stdout %q, want an error that is the removed line only for a removal, and stdout %q", err, w.out.String(), wantOut)
				}
				if after := w.ownerFiles(); !slices.EqualFunc(before[:], after[:], bytes.Equal) {
					t.Error("the owner state or the follower's record changed, and a refused read erases and writes nothing")
				}
				if out, err := w.pendingNoFollow(reqID); err == nil || out != "" {
					t.Errorf("pending --no-follow = %v and stdout %q, want an error and nothing printed", err, out)
				}
			})
		}
	}
}

func (w *world) hold(t *testing.T, signers ...ssh.Signer) changes.Change {
	t.Helper()
	doc := w.co.head
	doc.Previous, doc.Version = policydoc.Hash(w.co.policy.GetObject()), doc.Version+1
	doc.BreakGlass = policydoc.NewList(keyLine(edSigner(5).PublicKey()))
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policydoc.EncodeKeyList(policydoc.NewKeyList(doc, policydoc.Hash(raw)))
	if err != nil {
		t.Fatal(err)
	}
	entry := func(object []byte, namespace string) *commonv1.Entry {
		e := &commonv1.Entry{Object: object}
		for _, s := range signers {
			sig, err := sshsig.Sign(s, namespace, object)
			if err != nil {
				t.Fatal(err)
			}
			e.Sigs = append(e.Sigs, sig)
		}
		return e
	}
	c := changes.Change{Pair: &ownerv1.PublishPolicyRequest{Policy: entry(raw, policydoc.Namespace), Keylist: entry(list, policydoc.KeyListNamespace)}}
	file, err := changes.Encode(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.paths.Owner, localstate.PendingPublishFile), file, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) signedHere(t *testing.T, posted bool) {
	t.Helper()
	j, err := approvaljournal.Open(filepath.Join(w.paths.Owner, localstate.ApprovalJournalFile), w.admin.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	req := agentdoc.Request{Account: "deploy", Agent: "agent-m", Host: "s1", ID: reqID, Reason: reason, Tenant: tenant, TS: epochTS - 60, TTL: 600}
	if err := j.Sign(req, []byte("a certificate")); err != nil {
		t.Fatal(err)
	}
	if posted {
		if err := j.Post(t.Context(), reqID, func(context.Context, string, []byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPendingListsTheChangeThatThisDeviceHolds(t *testing.T) {
	tests := []struct {
		name   string
		signer ssh.Signer
		says   string
		never  string
	}{
		{"the phone signed it", phoneKey, "(version 2) waits for 1 more of your admin keys", "can't be completed"},
		// The version is the file's claim until a signature is verified, so a change that fails to verify is named by its ID alone.
		{"a key that the head does not list signed it", edSigner(2), "can't be completed, because", "(version"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldAt(t, 2)
			held := w.hold(t, tc.signer)
			screen := w.pending(false)
			if !strings.Contains(screen, "The change that this device holds:\n  "+held.ID()+" "+tc.says) || strings.Contains(screen, tc.never) || strings.Contains(screen, "Nothing waits for you") {
				t.Errorf("the screen is\n%s\nwant the line %q of %s, no %q and no word that nothing waits", screen, tc.says, held.ID(), tc.never)
			}
			if got := w.pending(true); strings.Contains(got, held.ID()) {
				t.Errorf("pending --json holds the change %s, and version 1 of the document has no kind for it:\n%s", held.ID(), got)
			}
		})
	}
}

func TestPendingPrintsWhatThisDeviceKnowsWhenTheServiceFails(t *testing.T) {
	tests := []struct {
		name  string
		fail  func(t *testing.T, w *world)
		says  string
		held  string
		shown bool
	}{
		{"a head that can't be read", func(_ *testing.T, w *world) { w.co.downPolicy.Store(true) }, "",
			": its signatures could not be counted, because the head could not be read", false},
		{"a page that lists 1 request ID twice", func(t *testing.T, w *world) {
			twice := func(r *agentdoc.Request) { r.ID, r.Reason = goodID, "restart nginx" }
			w.co.list(request(t, edSigner(1), twice), request(t, edSigner(1), twice))
		}, "lists r-" + goodID + " twice in 1 page", "", true},
	}
	for _, tc := range tests {
		for _, form := range forms {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				w := newWorldAt(t, 2)
				w.signedHere(t, false)
				held := w.hold(t, phoneKey)
				tc.fail(t, w)
				err := (Approver{Admin: w.admin, Verifier: w.verifier, JSON: form.json}).Pending(t.Context())
				screen := w.out.String()
				switch {
				case err == nil || !strings.Contains(err.Error(), tc.says):
					t.Errorf("pending = %v, want a failure that says %q", err, tc.says)
				case form.json && screen != "":
					t.Errorf("pending --json printed %q on an error, want nothing", screen)
				case !form.json:
					for _, want := range []string{"r-" + reqID + "  tilism approve r-" + reqID + " sends it", held.ID() + tc.held} {
						if !strings.Contains(screen, want) {
							t.Errorf("the screen lacks %q:\n%s", want, screen)
						}
					}
					if !tc.shown && strings.Contains(screen, "(version") {
						t.Errorf("the screen names a version that no signature was read for:\n%s", screen)
					}
					if strings.Contains(screen, "nginx") {
						t.Errorf("the screen shows a field of the page that failed:\n%s", screen)
					}
				}
			})
		}
	}
}

func TestPendingNeverOffersARequestThatThisDeviceSigned(t *testing.T) {
	tests := []struct {
		name   string
		posted bool
		says   string
		unsent int
	}{
		{"the certificate was sent", true, "r-" + reqID + " was signed and sent from this device, and the coordination service still lists it", 0},
		{"the certificate was not sent", false, "tilism approve r-" + reqID + " sends it", 1},
	}
	for _, tc := range tests {
		for _, form := range forms {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				w := newWorld(t)
				w.co.list(request(t, edSigner(1), nil))
				w.signedHere(t, tc.posted)
				if form.json {
					l := w.pendingDoc()
					if len(l.Waiting) != 0 || len(l.NotShown) != 0 || len(l.Unsent) != tc.unsent {
						t.Errorf("the listing is %+v, want nothing waiting and %d unsent", l, tc.unsent)
					}
					return
				}
				screen := w.pending(false)
				if !strings.Contains(screen, tc.says) || strings.Contains(screen, "Requests that wait for you") || strings.Contains(screen, "asks to log in") || strings.Contains(screen, reason) {
					t.Errorf("the screen is\n%s\nwant %q, no request under the heading of approve and no field of the request", screen, tc.says)
				}
			})
		}
	}
}

type cannotVerifyThe struct {
	inner  *sshsig.OpenSSHVerifier
	policy []byte
}

func (c cannotVerifyThe) VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	if bytes.Equal(msg, c.policy) {
		return sshsig.Verified{}, fmt.Errorf("%w: a test", sshsig.ErrCannotVerify)
	}
	return c.inner.VerifyAll(ctx, keys, namespace, msg, armored, need)
}

func TestPendingNeverCountsWhatTheVerifierCouldNotRead(t *testing.T) {
	w := newWorldAt(t, 2)
	held := w.hold(t, phoneKey)
	err := (Approver{Admin: w.admin, Verifier: cannotVerifyThe{inner: w.verifier, policy: held.Pair.GetPolicy().GetObject()}}).Pending(t.Context())
	screen := w.out.String()
	if !errors.Is(err, sshsig.ErrCannotVerify) || !strings.Contains(screen, held.ID()+": its signatures could not be counted, because ssh-keygen could not be run") || strings.Contains(screen, "waits for") || strings.Contains(screen, "(version") {
		t.Errorf("pending = %v and the screen is\n%s\nwant an error that wraps %v, and the line that says that the signatures could not be counted, with no number", err, screen, sshsig.ErrCannotVerify)
	}
}

func TestPendingHoldsNoLockWhileTheServiceAnswersAnyOfItsCalls(t *testing.T) {
	tests := []struct {
		name string
		run  func(w *world) error
	}{
		{"pending, which follows the head and lists the requests", func(w *world) error {
			return Approver{Admin: w.admin, Verifier: w.verifier, JSON: true}.Pending(w.t.Context())
		}},
		{"pending --no-follow, which reads 1 request", func(w *world) error {
			_, err := w.pendingNoFollow(reqID)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.list(request(t, edSigner(1), nil))
			w.pending(true)
			var calls, busy atomic.Int64
			try := func() {
				calls.Add(1)
				h, err := w.admin.HoldStateWithin(context.Background(), 0)
				if err != nil {
					busy.Add(1)
					return
				}
				_ = h.Release()
			}
			w.co.onCall.Store(&try)
			if err := tc.run(w); err != nil {
				t.Fatal(err)
			}
			if calls.Load() == 0 || busy.Load() != 0 {
				t.Errorf("%d of %d calls to the service found the owner locks held, want none of at least 1", busy.Load(), calls.Load())
			}
		})
	}
}

func (w *world) pendingNoFollow(id string) (string, error) {
	w.t.Helper()
	w.out.Reset()
	err := Approver{Admin: w.admin, Verifier: w.verifier}.PendingNoFollow(w.t.Context(), id)
	return w.out.String(), err
}

func (w *world) ownerFiles() [2][]byte {
	w.t.Helper()
	var files [2][]byte
	for i, name := range []string{localstate.StateFile, localstate.FollowerFile} {
		if b, err := os.ReadFile(filepath.Join(w.paths.Owner, name)); err == nil { //nolint:gosec // G304: the world's own temporary directory
			files[i] = b
		}
	}
	return files
}

func TestPendingNoFollowJudgesUnderTheStoredHeadAndFetchesNoPolicy(t *testing.T) {
	w := newWorld(t)
	w.co.list(request(t, edSigner(1), nil))
	want := w.pendingDoc().Waiting
	w.co.downPolicy.Store(true)
	before := w.ownerFiles()
	out, err := w.pendingNoFollow(reqID)
	var got decodedListing
	if jsonErr := json.Unmarshal([]byte(out), &got); err != nil || jsonErr != nil {
		t.Fatalf("pending --no-follow = %v, %v and %q, want 1 JSON document", err, jsonErr, out)
	}
	if len(want) != 1 || !slices.Equal(got.Waiting, want) || len(got.NotShown) != 0 || got.More {
		t.Errorf("waiting = %v, not_shown = %v and more = %v, want the 1 request of pending --json, %v", got.Waiting, got.NotShown, got.More, want)
	}
	if after := w.ownerFiles(); !slices.EqualFunc(before[:], after[:], bytes.Equal) {
		t.Error("the owner state or the follower's record changed, and the no-follow read writes neither")
	}
}

func TestPendingNoFollowEndsWithNothingOnStdoutWhenItCannotJudge(t *testing.T) {
	tests := []struct {
		name    string
		skipRun bool
		prepare func(w *world, s *keys.State)
		is      error
		says    string
	}{
		{name: "a device that stored no head", skipRun: true, is: publish.ErrNoStoredHead},
		{name: "a state that follows a later version than the record", prepare: func(_ *world, s *keys.State) { s.Head.Version++ }, is: publish.ErrStateOffTheStoredHead},
		{name: "a stored head that has expired", prepare: func(w *world, _ *keys.State) { w.later(7201 * time.Second) }, is: policydoc.ErrExpired},
		{name: "a service with no GetRequest", prepare: func(w *world, _ *keys.State) { w.co.noGet.Store(true) }, says: "gives no single request"},
		{name: "a service that is down", prepare: func(w *world, _ *keys.State) { w.co.downGet.Store(true) }, says: "the request could not be read"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.list(request(t, edSigner(1), nil))
			if !tc.skipRun {
				w.pending(true)
			}
			s, err := keys.Load(w.paths.Owner)
			if err != nil {
				t.Fatal(err)
			}
			if tc.prepare != nil {
				tc.prepare(w, &s)
			}
			if err := keys.Save(w.paths.Owner, s); err != nil {
				t.Fatal(err)
			}
			before, lists := w.ownerFiles(), w.co.lists
			out, err := w.pendingNoFollow(reqID)
			if err == nil || out != "" || w.co.lists != lists {
				t.Fatalf("pending --no-follow = %v, stdout %q and %d listings after %d, want an error, nothing printed and no listing", err, out, w.co.lists, lists)
			}
			if tc.is != nil && !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("pending --no-follow = %v, want %v and %q", err, tc.is, tc.says)
			}
			if after := w.ownerFiles(); !slices.EqualFunc(before[:], after[:], bytes.Equal) {
				t.Error("the owner state or the follower's record changed, and the no-follow read writes neither")
			}
		})
	}
}

func TestPendingNoFollowShowsNothingForAnAnswerThatIsNotThePendingRequestAsked(t *testing.T) {
	denied := request(t, edSigner(1), nil)
	denied.State = ownerv1.RequestState_REQUEST_STATE_DENIED
	tests := []struct {
		name          string
		answer        *ownerv1.AccessRequest
		approveAgrees bool
		notShown      []hiddenDoc
	}{
		{name: "an ID that the service does not hold", approveAgrees: true},
		{name: "a request that is not pending", answer: denied},
		{name: "a request with another ID than the one asked", answer: request(t, edSigner(1), func(r *agentdoc.Request) { r.ID = goodID }), approveAgrees: true},
		{name: "an old request with another ID than the one asked", answer: request(t, edSigner(1), func(r *agentdoc.Request) { r.ID, r.TS = goodID, epochTS-901 }), approveAgrees: true},
		{name: "an answer that no agent of the stored head signed", answer: request(t, edSigner(2), func(r *agentdoc.Request) { r.ID = goodID }), notShown: []hiddenDoc{{1, "no-agent"}}},
	}
	examples := jsondoctest.Examples(t, "`tilism pending --json`")
	if len(examples) != 3 {
		t.Fatalf("the pending --json section holds %d json examples, want the full one, the empty one and the removed one of rule 12", len(examples))
	}
	empty := examples[1]
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.pending(true)
			w.co.answerEveryGetWith(tc.answer)
			out, err := w.pendingNoFollow(reqID)
			if tc.notShown != nil {
				var got decodedListing
				if jsonErr := json.Unmarshal([]byte(out), &got); err != nil || jsonErr != nil || !slices.Equal(got.NotShown, tc.notShown) || len(got.Waiting) != 0 {
					t.Errorf("pending --no-follow = %v, %v and %q, want 1 document with only the not_shown %v", err, jsonErr, out, tc.notShown)
				}
			} else if err != nil || out != empty {
				t.Errorf("pending --no-follow = %v and %q, want the empty document %q", err, out, empty)
			}
			if tc.approveAgrees {
				if err := w.approve(reqID, "y\n", false); !errors.Is(err, ErrNotFound) {
					t.Errorf("approve of the same answer = %v, want %v", err, ErrNotFound)
				}
			}
		})
	}
}
