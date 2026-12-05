package signin

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/internal/client/console"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const relayLine = "This is a relay address that hides the real one."

func TestAnAddSignsTheRecordOfItsRunOnceAndSendsIt(t *testing.T) {
	for _, tt := range []struct {
		name   string
		record *ownerv1.MethodRecord
		shown  []string
		relay  bool
	}{
		{"google with an email", googleRecord("owner@example.com"), []string{"Add a way to sign in: Google", "110169484474386276334", "owner@example.com"}, false},
		{"google with no email", googleRecord(""), []string{"110169484474386276334"}, false},
		{"github with a login", githubRecord("octo-cat"), []string{"Add a way to sign in: GitHub", "583231", "octo-cat"}, false},
		{"github with no login", githubRecord(""), []string{"583231"}, false},
		{"a passkey", passkeyRecord(), []string{"Add a way to sign in: passkey", "AAECAwQFBgcICQoLDA0ODw", "sha256:dbe9294b"}, false},
		{"apple with a relay email", appleRecord("x1y2@privaterelay.appleid.com"), []string{"Add a way to sign in: Apple", "x1y2@privaterelay.appleid.com"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.record = tt.record
			err := w.owner().Add(t.Context(), tt.record.GetProvider())
			if err != nil {
				t.Fatalf("Add = %v", err)
			}
			starts, finishes, applies := w.co.counts()
			if starts != 1 || finishes != 1 || applies != 1 {
				t.Fatalf("%d starts, %d finishes and %d applies, want 1 of each", starts, finishes, applies)
			}
			c, err := readauth.ParseMethodChange(w.co.applies[0])
			if err != nil {
				t.Fatalf("the sent document doesn't parse: %v", err)
			}
			want := readauth.MethodChange{Aud: audOf(t, w), Change: w.co.starts[0].GetChange(), Op: readauth.OpAdd, Iat: epoch.Unix(),
				Exp: epoch.Add(readauth.Life).Unix(), Provider: tt.record.GetProvider(), Subject: tt.record.GetSubject(),
				Email: tt.record.GetEmail(), Login: tt.record.GetLogin(), Credential: tt.record.GetCredential(), KeyHash: tt.record.GetKeyHash()}
			if c != want {
				t.Errorf("the document is %+v, want %+v", c, want)
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{w.admin.PublicKey()}, readauth.SignInMethodNamespace, w.co.applies[0], w.co.sigs[0]); err != nil {
				t.Errorf("the signature doesn't verify under the admin key: %v", err)
			}
			screen := w.out.String()
			for _, s := range append(tt.shown, verified, startedAdd) {
				if !strings.Contains(screen, s) {
					t.Errorf("the screen lacks %q:\n%s", s, screen)
				}
			}
			if strings.Contains(screen, relayLine) != tt.relay {
				t.Errorf("the screen's relay line is there: %v, want %v:\n%s", !tt.relay, tt.relay, screen)
			}
			w.assertNoSecret(screen)
		})
	}
}

func TestAnAddThatCantSignSignsNothing(t *testing.T) {
	spent := applyAnswer{verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, refusal: ownerv1.Refusal_REFUSAL_SPENT}
	for _, tt := range []struct {
		name         string
		provider     string
		edit         func(*world)
		want         error
		wantStarts   int
		wantFinishes int
		wantApplies  int
	}{
		{"a head with no console_url starts nothing", "google", func(w *world) { w.head.Services.ConsoleURL = "" }, console.ErrNoConsole, 0, 0, 0},
		{"an answer of no signs nothing", "google", func(w *world) { w.answer = "n" }, ErrDeclined, 1, 1, 0},
		{"a key that the head doesn't hold starts no sign-in at the provider", "google", func(w *world) { w.admin = newSigner(t) }, ErrNotAdminKey, 0, 0, 0},
		{"a Spent of another document is no success", "google", func(w *world) { w.co.answers = []applyAnswer{spent} }, ErrSpent, 1, 1, 1},
		{"a 65th method is full", "google", func(w *world) {
			w.co.answers = []applyAnswer{{err: connect.NewError(connect.CodeResourceExhausted, "64 methods")}}
		}, ErrFull, 1, 1, 1},
		{"a lost redeem is never tried again", "google", func(w *world) { w.co.finishDrop = true }, ErrNotFinished, 1, 1, 0},
		{"apple on a coordination service that adds none yet", "apple", func(w *world) {
			w.co.startErr = connect.NewError(connect.CodeFailedPrecondition, "apple is v0.2.2")
		}, ErrNoApple, 1, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.record = googleRecord("owner@example.com")
			tt.edit(w)
			err := w.owner().Add(t.Context(), tt.provider)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Add = %v, want %v", err, tt.want)
			}
			starts, finishes, applies := w.co.counts()
			if starts != tt.wantStarts || finishes != tt.wantFinishes || applies != tt.wantApplies {
				t.Errorf("%d starts, %d finishes and %d applies, want %d, %d and %d", starts, finishes, applies, tt.wantStarts, tt.wantFinishes, tt.wantApplies)
			}
			w.assertNoSecret(w.out.String(), err.Error())
		})
	}
}

func TestALostApplyIsSentOnceMoreWithTheSameBytes(t *testing.T) {
	w := newWorld(t)
	w.co.record = googleRecord("owner@example.com")
	w.co.answers = []applyAnswer{{dropAfterApply: true}}
	if err := w.owner().Add(t.Context(), "google"); err != nil {
		t.Fatalf("Add = %v, want the resend's DUPLICATE as success", err)
	}
	if len(w.co.applies) != 2 || string(w.co.applies[0]) != string(w.co.applies[1]) || string(w.co.sigs[0]) != string(w.co.sigs[1]) {
		t.Errorf("the fake got %d applies, want the same bytes twice", len(w.co.applies))
	}
}

func TestTheAddDocumentHoldsOnlyTheRecordForTheProviderAsked(t *testing.T) {
	aud := "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab"
	const change = "5f2b8c1d9e7a4036b1c2d3e4f5a69788"
	c, err := buildAdd(&ownerv1.MethodRecord{Provider: "google", Subject: proto.String("110"), Email: proto.String("a@b@c")}, "google", aud, change, epoch)
	if err != nil || c.Email != "" {
		t.Errorf("buildAdd of an email outside the grammar = %+v, %v, want a document with no email", c, err)
	}
	if _, err := buildAdd(githubRecord("octo"), "google", aud, change, epoch); !errors.Is(err, ErrOtherProvider) {
		t.Errorf("buildAdd of a github record for a google add = %v, want %v", err, ErrOtherProvider)
	}
}

func TestARelayAddressIsMarkedOnlyAtItsProvidersRelayDomain(t *testing.T) {
	for _, tt := range []struct {
		provider, email string
		want            bool
	}{
		{"apple", "x@privaterelay.appleid.com", true},
		{"apple", "x@PrivateRelay.AppleID.com", true},
		{"apple", "x@example.com", false},
		{"google", "x@privaterelay.appleid.com", false},
	} {
		line, ok := RelayAddress(tt.provider, tt.email)
		if ok != tt.want || ok != strings.HasPrefix(line, relayLine) {
			t.Errorf("RelayAddress(%q, %q) = %q, %v, want %v", tt.provider, tt.email, line, ok, tt.want)
		}
	}
}

func audOf(t *testing.T, w *world) string {
	t.Helper()
	service, aud, err := audience(w.acct)
	if err != nil || service == nil {
		t.Fatal(err)
	}
	return aud
}
