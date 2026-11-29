package approve

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/approval"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/texts"
)

func certOf(t *testing.T, w *world, id string) *ssh.Certificate {
	t.Helper()
	raw, ok := w.co.certs()[id]
	if !ok {
		t.Fatalf("the service holds no certificate for %s", id)
	}
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("the stored bytes are a %T, not a certificate", pub)
	}
	return cert
}

func TestApproveSignsTheCertificateThatItShowed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*agentdoc.Request)
		shows  []string
		root   bool
	}{
		{"a deploy login", nil, []string{
			`the agent "agent-m" asks to log in as "deploy" on "s1" for 600 seconds`,
			`The agent's reason: "rotate the logs of s1"`,
			`principal   "deploy@s1"`, `command     (none)`, `from        (none)`, `extensions  "permit-pty"`,
		}, false},
		{"a root login that forces a command with quotes", func(r *agentdoc.Request) {
			r.Account, r.Command, r.Reason = "root", `systemctl restart "db"; id`, `the "db" is down \o/`
		}, []string{
			`The agent's reason: "the \"db\" is down \\o/"`,
			`principal   "root@s1"`, `command     "systemctl restart \"db\"; id"`,
		}, true},
		{"a login as an account whose role has sudo", func(r *agentdoc.Request) { r.Account = "ops" }, []string{`principal   "ops@s1"`}, true},
		{"a login as an account that runs commands as one that has sudo", func(r *agentdoc.Request) { r.Account = "svc" }, []string{`principal   "svc@s1"`}, true},
		{"a login as the break-glass account of a host", func(r *agentdoc.Request) { r.Host, r.Account = "s2", "owner" }, []string{`principal   "owner@s2"`}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			listed := request(t, edSigner(1), tc.mutate)
			w.co.list(listed)
			if got := strings.Contains(w.pending(false), "this login reaches root on the server"); got != tc.root {
				t.Errorf("the listing carries the root line = %v, want %v", got, tc.root)
			}
			if got := w.pendingDoc().Waiting; len(got) != 1 || got[0].ReachesRoot != tc.root {
				t.Errorf("pending --json holds %+v, want 1 request with reaches_root = %v", got, tc.root)
			}
			w.out.Reset()
			if err := w.approve(reqID, "y\n", false); err != nil {
				t.Fatalf("approve: %v", err)
			}
			cert := certOf(t, w, reqID)
			req, err := agentdoc.DecodeRequest(listed.GetRequest().GetPayload())
			if err != nil {
				t.Fatal(err)
			}
			if err := approval.CheckOwnerCert(w.co.head, tenant, req, cert, epoch); err != nil {
				t.Errorf("the stored certificate fails the check that the service runs: %v", err)
			}
			if got, want := ssh.FingerprintSHA256(cert.SignatureKey), ssh.FingerprintSHA256(signertest.PublicKey()); got != want {
				t.Errorf("the certificate is signed by %s, want the admin key %s", got, want)
			}
			screen := w.out.String()
			shown := slices.Concat(tc.shows, []string{
				fmt.Sprintf("key         %s, the key of the agent %q", ssh.FingerprintSHA256(cert.Key), cert.KeyId),
				fmt.Sprintf("valid       %s to %s", at(cert.ValidAfter), at(cert.ValidBefore)), fmt.Sprintf("serial      %d", cert.Serial),
			})
			for _, line := range shown {
				if !strings.Contains(screen, line) {
					t.Errorf("the screen lacks %q:\n%s", line, screen)
				}
			}
			if got := strings.Contains(screen, "Whether a second login on it raises an alarm could not be checked."); got != tc.root {
				t.Errorf("the screen carries the reuse sentence = %v, want %v", got, tc.root)
			}
			if got := w.asked(); len(got) != 1 {
				t.Errorf("the helper was asked %v, want the certificate alone, because the upload's call token is the read key's", got)
			}
			if signed, pending := w.journaled(reqID); !signed || pending != 0 {
				t.Errorf("the journal holds signed = %v and %d pending certificates, want a signed line and a posted one", signed, pending)
			}
		})
	}
}

func TestApproveSignsWithAHelperAheadOfTheHead(t *testing.T) {
	w := newWorld(t)
	ahead := w.co.head
	ahead.Version, ahead.Previous = ahead.Version+1, policydoc.Hash(w.co.policy.GetObject())
	raw, err := policydoc.Encode(&ahead)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	t.Setenv(signertest.StateEnv, state)
	if err := signertest.HoldBaseline(state, raw); err != nil {
		t.Fatal(err)
	}
	w.co.list(request(t, edSigner(1), nil))
	if err := w.approve(reqID, "y\n", false); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got := w.asked(); len(got) != 1 {
		t.Errorf("the helper was asked %v, want the certificate", got)
	}
}

func TestApproveRefusesBeforeItSigns(t *testing.T) {
	list := func(t *testing.T, w *world) { w.co.list(request(t, edSigner(1), nil)) }
	signedNotStored := func(t *testing.T, w *world) {
		list(t, w)
		w.co.downApprove.Store(true)
		if err := w.approve(reqID, "y\n", false); err == nil {
			t.Fatal("the approval against a service that is down did not fail")
		}
		w.co.downApprove.Store(false)
		w.out.Reset()
	}
	tests := []struct {
		name      string
		setup     func(t *testing.T, w *world)
		answer    string
		terminal  bool
		want      error
		calls     int
		journaled bool
		shown     bool
	}{
		{name: "no terminal and no --yes", setup: list, answer: "y\n", want: ErrNoTerminal},
		{name: "a request 901 seconds old", setup: func(t *testing.T, w *world) {
			w.co.list(request(t, edSigner(1), func(r *agentdoc.Request) { r.TS = epochTS - 901 }))
		}, answer: "y\n", terminal: true, want: agentdoc.ErrWindow},
		{name: "a request that no agent of the policy signed", setup: func(t *testing.T, w *world) { w.co.list(request(t, edSigner(2), nil)) }, answer: "y\n", terminal: true, want: ErrNotFound},
		// The world's key is an exec helper that batches, and approve still asks: only a batch promises that the helper shows
		// what it signs.
		{name: "an answer of n, from an exec helper that batches", setup: list, answer: "n\n", terminal: true, want: ErrDeclined, calls: 1, shown: true},
		{name: "a head that has lapsed", setup: func(t *testing.T, w *world) {
			w.co.list(request(t, edSigner(1), func(r *agentdoc.Request) { r.TS = epochTS + 3*3600 - 60 }))
			w.later(3 * time.Hour)
		}, answer: "y\n", terminal: true, want: policydoc.ErrExpired},
		{name: "an ID that was signed for before a restart, which the service still lists as pending", setup: func(t *testing.T, w *world) {
			list(t, w)
			if err := w.approve(reqID, "y\n", false); err != nil {
				t.Fatalf("the first approval: %v", err)
			}
			w.out.Reset()
		}, answer: "y\n", terminal: true, want: ErrSigned, journaled: true},
		{name: "a certificate that fails its check once it is signed", setup: func(t *testing.T, w *world) {
			list(t, w)
			w.afterAnswer = func() { w.later(700 * time.Second) }
		}, answer: "y\n", terminal: true, want: approval.ErrInvalid, calls: 2, shown: true},
		{name: "a signed certificate that the policy does not allow when it is sent again", setup: func(t *testing.T, w *world) {
			signedNotStored(t, w)
			w.later(700 * time.Second)
		}, answer: "y\n", terminal: true, want: approval.ErrInvalid, journaled: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.setup(t, w)
			w.admin.Terminal = tc.terminal
			ran, stored, listsBefore := w.helperCalls(), len(w.co.certs()), w.co.lists
			if err := w.approve(reqID, tc.answer, false); !errors.Is(err, tc.want) {
				t.Errorf("approve = %v, want %v", err, tc.want)
			}
			if got := w.helperCalls() - ran; got != tc.calls {
				t.Errorf("the approval ran the helper %d times, want %d", got, tc.calls)
			}
			if got := len(w.co.certs()) - stored; got != 0 {
				t.Errorf("the service stored %d new certificates, want 0", got)
			}
			if got := w.co.lists - listsBefore; got != 0 {
				t.Errorf("the approval read %d pages of the listing, want a lookup with GetRequest alone", got)
			}
			if got, _ := w.journaled(reqID); got != tc.journaled {
				t.Errorf("the journal holds a signed line = %v, want %v", got, tc.journaled)
			}
			if got := strings.Contains(w.out.String(), reason); got != tc.shown {
				t.Errorf("the screen showed the request's reason = %v, want %v:\n%s", got, tc.shown, w.out.String())
			}
		})
	}
}

func TestApproveStopsReadingAListingAtItsCaps(t *testing.T) {
	other := func(t *testing.T, n int) []*ownerv1.AccessRequest {
		var out []*ownerv1.AccessRequest
		for i := range n {
			out = append(out, request(t, edSigner(1), func(r *agentdoc.Request) { r.ID = fmt.Sprintf("%032x", i+1) }))
		}
		return out
	}
	tests := []struct {
		name     string
		requests func(t *testing.T) []*ownerv1.AccessRequest
		pageSize int
		says     string
		lists    int
	}{
		{"10 pages of other requests", func(t *testing.T) []*ownerv1.AccessRequest {
			return append(other(t, maxPages), request(t, edSigner(1), nil))
		}, 1, ErrNotFound.Error(), maxPages},
		{"5 documents that no agent signed under the ID", func(t *testing.T) []*ownerv1.AccessRequest {
			var out []*ownerv1.AccessRequest
			for i := range maxCandidates + 1 {
				out = append(out, request(t, edSigner(2), func(r *agentdoc.Request) { r.Reason = fmt.Sprintf("rogue %d", i) }))
			}
			return append(out, request(t, edSigner(1), nil))
		}, 0, "lists more than 4 documents", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.noGet.Store(true)
			w.co.paged(tc.pageSize)
			w.co.list(tc.requests(t)...)
			err := w.approve(reqID, "y\n", false)
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("approve = %v, want an error that says %q", err, tc.says)
			}
			if got := w.co.lists; got != tc.lists {
				t.Errorf("the approval read %d pages, want %d", got, tc.lists)
			}
			if got := len(w.asked()); got != 0 {
				t.Errorf("the helper was asked to sign %d times, want 0", got)
			}
		})
	}
}

func TestAServiceThatListsOneIDTwiceGetsOneCertificate(t *testing.T) {
	w := newWorld(t)
	w.co.noGet.Store(true)
	rogue := request(t, edSigner(2), func(r *agentdoc.Request) { r.TTL, r.Reason = 1200, "rogue" })
	a := request(t, edSigner(1), func(r *agentdoc.Request) { r.TTL, r.Reason = 600, "A" })
	b := request(t, edSigner(1), func(r *agentdoc.Request) { r.TTL, r.Reason = 3600, "B" })
	w.co.list(rogue, a, b)
	if err := w.approve(reqID, "y\n", false); err != nil {
		t.Fatalf("the first approval: %v", err)
	}
	if got := certOf(t, w, reqID).ValidBefore - epochTS; got != 600 {
		t.Errorf("the certificate lives %d seconds after now, want the 600 of the first document that an agent signed", got)
	}
	w.co.list(b)
	if err := w.approve(reqID, "y\n", false); !errors.Is(err, ErrSigned) {
		t.Errorf("the second approval = %v, want %v", err, ErrSigned)
	}
	if got := len(w.co.certs()); got != 1 {
		t.Errorf("the service holds %d certificates, want 1", got)
	}
	if got := w.asked(); len(got) != 1 {
		t.Errorf("the helper was asked %v, want the certificate of the first approval alone", got)
	}
}

func TestApproveSendsASignedCertificateAgainAndSignsNoSecondOne(t *testing.T) {
	w := newWorld(t)
	a := request(t, edSigner(1), func(r *agentdoc.Request) { r.Reason = "A" })
	other := request(t, edSigner(1), func(r *agentdoc.Request) { r.Reason = "B" })
	w.co.list(a)
	w.co.downApprove.Store(true)
	if err := w.approve(reqID, "y\n", false); err == nil || !strings.Contains(err.Error(), "sends it again") {
		t.Fatalf("the approval against a service that is down = %v, want an error that says that the certificate is kept", err)
	}
	w.co.downApprove.Store(false)
	w.co.list(other)
	if err := w.approve(reqID, "", false); !errors.Is(err, ErrSigned) || len(w.co.certs()) != 0 {
		t.Errorf("the approval of another document under the ID = %v with %d stored, want %v and none", err, len(w.co.certs()), ErrSigned)
	}
	w.co.list(a)
	t.Setenv(signertest.FaultEnv, signertest.FaultOwnerDenied)
	if err := w.approve(reqID, "y\n", false); err != nil {
		t.Fatalf("the second approval: %v", err)
	}
	if got := len(w.asked()); got != 1 {
		t.Errorf("the helper was asked %v, want the certificate alone", w.asked())
	}
	if got := w.co.denied(); len(got) != 0 {
		t.Errorf("the service was asked to deny %+v after the owner approved", got)
	}
	if signed, pending := w.journaled(reqID); !signed || pending != 0 {
		t.Errorf("the journal holds signed = %v and %d pending, want a signed line and a posted one", signed, pending)
	}
	if cert := certOf(t, w, reqID); !bytes.Equal(cert.Marshal(), w.co.certs()[reqID]) {
		t.Error("the service holds bytes that are not the certificate that was signed")
	}
}

func TestApproveSendsTheDenialThatTheOwnerGaveInTheHelper(t *testing.T) {
	tests := []struct {
		name    string
		fault   string
		refuse  ownerv1.Refusal
		denied  bool
		sent    bool
		errSays string
	}{
		{name: "the answer with status 3", fault: signertest.FaultOwnerDenied, denied: true, sent: true, errSays: "request r-" + reqID + " is denied, and nothing was signed"},
		{name: "a cancel, which is any other failure", fault: signertest.FaultFail, errSays: "signing the certificate"},
		{name: "a denial that another approval beat", fault: signertest.FaultOwnerDenied, refuse: ownerv1.Refusal_REFUSAL_STALE, sent: true, errSays: "decided the request first"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.list(request(t, edSigner(1), nil))
			w.co.denyWith = tc.refuse
			t.Setenv(signertest.FaultEnv, tc.fault)
			err := w.approve(reqID, "y\n", false)
			if got := errors.Is(err, ErrDeniedInHelper); got != tc.denied {
				t.Errorf("approve = %v, which is ErrDeniedInHelper = %v, want %v", err, got, tc.denied)
			}
			if err == nil || !strings.Contains(err.Error(), tc.errSays) {
				t.Errorf("approve = %v, want an error that says %q", err, tc.errSays)
			}
			var want []denial
			if tc.sent {
				want = []denial{{id: reqID}}
			}
			if got := w.co.denied(); !slices.Equal(got, want) {
				t.Errorf("the service was asked to deny %+v, want %+v, with no note", got, want)
			}
			if got := w.asked(); len(got) != 1 {
				t.Errorf("the helper was asked %v, want the certificate once and no second prompt", got)
			}
			if signed, pending := w.journaled(reqID); signed || pending != 0 || len(w.co.certs()) != 0 {
				t.Errorf("the journal holds signed = %v and %d pending, and the service holds %d certificates, want nothing signed or sent", signed, pending, len(w.co.certs()))
			}
		})
	}
}

func TestAnAnswerThatTheServiceWillNotChangeEndsTheUpload(t *testing.T) {
	tests := []struct {
		name   string
		refuse ownerv1.Refusal
		says   string
	}{
		{"another approval won", ownerv1.Refusal_REFUSAL_STALE, "decided the request first"},
		{"the request expired", ownerv1.Refusal_REFUSAL_WINDOW, "the request expired"},
		{"the service disagrees with the check", ownerv1.Refusal_REFUSAL_SCOPE, "they disagree"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := answer(&ownerv1.ApproveRequestResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &tc.refuse})
			if !errors.Is(got, approvaljournal.ErrFinal) || !strings.Contains(got.Error(), tc.says) {
				t.Errorf("answer = %v, want a final error that says %q", got, tc.says)
			}
		})
	}
}

func TestReuseSentenceIsTheManifestsText(t *testing.T) {
	until := time.Date(2027, 1, 2, 15, 4, 0, 0, time.UTC)
	tests := []struct {
		name  string
		state detection
		id    string
	}{
		{"detection is live", live, "reuse-live"},
		{"detection is unavailable on the host", unavailable, "reuse-unavailable"},
		{"detection could not be asked", unchecked, "reuse-unchecked"},
		{"a state that no code knows", detection(99), "reuse-unchecked"},
	}
	templates, err := texts.Templates()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := strings.NewReplacer("{until}", "15:04 UTC", "{host}", `"s2"`).Replace(templates[tc.id])
			if got, err := reuseSentence(tc.state, until, "s2"); err != nil || got != want {
				t.Errorf("reuseSentence = %q, %v, want %q", got, err, want)
			}
		})
	}
}
