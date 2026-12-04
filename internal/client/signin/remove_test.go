package signin

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

func listedMethods() []*ownerv1.SignInMethod {
	return []*ownerv1.SignInMethod{
		{Id: strings.Repeat("a", 32), Kind: "google", Subject: proto.String("110169484474386276334"), Email: proto.String("owner@example.com"), AddedAt: appliedAt},
		{Id: strings.Repeat("b", 32), Kind: "github", Subject: proto.String("583231"), Login: proto.String("octo-cat"), AddedAt: appliedAt, AddedFrom: proto.String("mac")},
		{Id: strings.Repeat("c", 32), Kind: "apple", Subject: proto.String("001234.abcdef.0123"), Email: proto.String("x1y2@privaterelay.appleid.com"), AddedAt: appliedAt, AddedFrom: proto.String("mac")},
		{Id: strings.Repeat("d", 32), Kind: "passkey", PasskeyLabel: proto.String("Laptop"), Credential: proto.String("AAECAwQFBgcICQoLDA0ODw"),
			KeyHash: proto.String("sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881"), AddedAt: appliedAt, AddedFrom: proto.String("mac")},
	}
}

func TestARemovalOrAToggleSignsTheListedMethodOnce(t *testing.T) {
	for _, tt := range []struct {
		name string
		run  func(o Owner, w *world) error
		want readauth.MethodChange
		ends string
	}{
		{"the sign-up's google identity", func(o Owner, w *world) error { return o.Remove(w.t.Context(), 1) },
			readauth.MethodChange{Op: readauth.OpRemove, Provider: "google", Subject: "110169484474386276334", Email: "owner@example.com"}, `Signing in with Google "owner@example.com" stops`},
		{"a github identity", func(o Owner, w *world) error { return o.Remove(w.t.Context(), 2) },
			readauth.MethodChange{Op: readauth.OpRemove, Provider: "github", Subject: "583231", Login: "octo-cat"}, `GitHub "octo-cat"`},
		{"an apple identity", func(o Owner, w *world) error { return o.Remove(w.t.Context(), 3) },
			readauth.MethodChange{Op: readauth.OpRemove, Provider: "apple", Subject: "001234.abcdef.0123", Email: "x1y2@privaterelay.appleid.com"}, relayLine},
		{"a passkey", func(o Owner, w *world) error { return o.Remove(w.t.Context(), 4) },
			readauth.MethodChange{Op: readauth.OpRemove, Provider: "passkey", Credential: passkeyRecord().GetCredential(),
				KeyHash: passkeyRecord().GetKeyHash()}, `passkey "Laptop"`},
		{"the providers off", func(o Owner, w *world) error { return o.Toggle(w.t.Context(), false) },
			readauth.MethodChange{Op: readauth.OpDisableProviders}, offEnds},
		{"the providers on", func(o Owner, w *world) error { return o.Toggle(w.t.Context(), true) },
			readauth.MethodChange{Op: readauth.OpEnableProviders}, onEnds},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.methods = &ownerv1.ListSignInMethodsResponse{Methods: listedMethods(), ProvidersOn: true, AccountCreatedAt: appliedAt}
			if err := tt.run(w.owner(), w); err != nil {
				t.Fatalf("the change = %v", err)
			}
			if len(w.co.applies) != 1 {
				t.Fatalf("the fake got %d applies, want 1", len(w.co.applies))
			}
			c, err := readauth.ParseMethodChange(w.co.applies[0])
			if err != nil {
				t.Fatal(err)
			}
			want := tt.want
			want.Aud, want.Change, want.Iat, want.Exp = audOf(t, w), c.Change, epoch.Unix(), epoch.Add(readauth.Life).Unix()
			if c != want {
				t.Errorf("the document is %+v, want %+v", c, want)
			}
			if screen := w.out.String(); !strings.Contains(screen, tt.ends) {
				t.Errorf("the screen lacks %q:\n%s", tt.ends, screen)
			}
		})
	}
}

func TestARemovalThatCantSignSignsNothing(t *testing.T) {
	for _, tt := range []struct {
		name   string
		n      int
		answer string
		want   error
	}{
		{"--method 5 on a list of 4", 5, "y", ErrNoSuchMethod},
		{"an answer of no", 1, "n", ErrDeclined},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.co.methods = &ownerv1.ListSignInMethodsResponse{Methods: listedMethods(), ProvidersOn: true, AccountCreatedAt: appliedAt}
			w.answer = tt.answer
			if err := w.owner().Remove(t.Context(), tt.n); !errors.Is(err, tt.want) {
				t.Errorf("Remove = %v, want %v", err, tt.want)
			}
			if _, _, applies := w.co.counts(); applies != 0 {
				t.Errorf("the fake got %d applies, want none", applies)
			}
		})
	}
}

func TestARemovalHoldsTheListedAttributesOfItsKind(t *testing.T) {
	m := listedMethods()[3]
	m.KeyHash = nil
	if _, err := BuildRemove(m, "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77 https://coordinator.example.com:8443 sha256:abababababababababababababababababababababababababababababababab", epoch); !errors.Is(err, readauth.ErrMalformed) {
		t.Errorf("BuildRemove of a passkey with no key_hash = %v, want %v", err, readauth.ErrMalformed)
	}
}
