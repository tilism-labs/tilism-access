package readauth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

var requestBody = []byte(`{"host":"web1.example.com"}`)

func callClaims(t testing.TB, s ssh.Signer) CallClaims {
	t.Helper()
	c := claims(t, s)
	return CallClaims{Aud: c.Aud, Body: BodyHash(requestBody), Exp: c.Exp, Iat: c.Iat, Key: c.Key, Proc: c.Proc}
}

func forgeCall(t testing.TB, c CallClaims, s ssh.Signer, ns string) string {
	t.Helper()
	doc, err := canon.Encode(&c)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, ns, doc)
	if err != nil {
		t.Fatal(err)
	}
	return join(doc, sig)
}

func TestCallPayloadRefusesWhatParseCallWouldRefuseAndNoKey(t *testing.T) {
	s := signerN(t, 1)
	for _, c := range []struct {
		name string
		key  ssh.PublicKey
		proc string
	}{
		{"a procedure that has no service", s.PublicKey(), "ListHosts"},
		{"no key", nil, procA},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := CallPayload(c.key, audience(t, tenantA), c.proc, requestBody, issued); !errors.Is(err, ErrMalformed) {
				t.Errorf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestCallPayloadIsWhatAssembleCallWrapsAndMakeCallSigns(t *testing.T) {
	s := signerN(t, 1)
	aud := audience(t, tenantA)
	payload, err := CallPayload(s.PublicKey(), aud, procA, requestBody, issued)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(s, CallNamespace, payload)
	if err != nil {
		t.Fatal(err)
	}
	header, err := AssembleCall(s.PublicKey(), payload, sig)
	if err != nil {
		t.Fatal(err)
	}
	made, err := MakeCall(s, aud, procA, requestBody, issued)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]string{"assembled": header, "made": made} {
		tok, err := ParseCall(h)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(tok.Message()) != string(payload) {
			t.Errorf("%s: document = %s, want the payload %s", name, tok.Message(), payload)
		}
	}
}

func TestAssembleCallRefusesAHeaderThatCannotPass(t *testing.T) {
	a, b := signerN(t, 1), signerN(t, 2)
	payload, err := CallPayload(a.PublicKey(), audience(t, tenantA), procA, requestBody, issued)
	if err != nil {
		t.Fatal(err)
	}
	sigIn := func(s ssh.Signer, ns string) []byte {
		sig, err := sshsig.Sign(s, ns, payload)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	good := sigIn(a, CallNamespace)
	if _, err := AssembleCall(a.PublicKey(), payload, good); err != nil {
		t.Fatalf("the header every row starts from: %v", err)
	}
	for _, c := range []struct {
		name string
		key  ssh.PublicKey
		sig  []byte
		want error
	}{
		{"no signature, which ParseCall refuses", a.PublicKey(), nil, ErrMalformed},
		{"a key that is not the key claim", b.PublicKey(), good, ErrKey},
		{"a signature in the read namespace", a.PublicKey(), sigIn(a, Namespace), sshsig.ErrNamespace},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := AssembleCall(c.key, payload, c.sig); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestParseCallRefusesWhatIsNotACallToken(t *testing.T) {
	s := signerN(t, 1)
	if _, err := ParseCall(forgeCall(t, callClaims(t, s), s, CallNamespace)); err != nil {
		t.Fatalf("the token every row starts from: %v", err)
	}
	with := func(edit func(*CallClaims)) string {
		c := callClaims(t, s)
		edit(&c)
		return forgeCall(t, c, s, CallNamespace)
	}
	for _, c := range []struct{ name, header string }{
		{"a read token", forge(t, claims(t, s), s, Namespace)},
		{"body without the sha256 prefix", with(func(c *CallClaims) { c.Body = strings.TrimPrefix(c.Body, "sha256:") })},
		{"body in upper case", with(func(c *CallClaims) { c.Body = "sha256:" + strings.ToUpper(strings.TrimPrefix(c.Body, "sha256:")) })},
		{"body of the wrong length", with(func(c *CallClaims) { c.Body = c.Body[:len(c.Body)-2] })},
		{"a claim that a read token holds too", with(func(c *CallClaims) { c.Proc = "/v1/hosts" })},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseCall(c.header); !errors.Is(err, ErrMalformed) {
				t.Errorf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestParseRefusesACallToken(t *testing.T) {
	s := signerN(t, 1)
	if _, err := Parse(forgeCall(t, callClaims(t, s), s, CallNamespace)); !errors.Is(err, ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}

func TestCallCheckHoldsTheClaimsToThisCall(t *testing.T) {
	s := signerN(t, 1)
	tok, err := ParseCall(forgeCall(t, callClaims(t, s), s, CallNamespace))
	if err != nil {
		t.Fatal(err)
	}
	expect := func(edit func(*Expect)) Expect {
		e := Expect{Tenant: tenantA, Services: []*svc.Service{service(t, "ab")}, Procedure: procA, Now: issued.Add(time.Minute)}
		edit(&e)
		return e
	}
	for _, c := range []struct {
		name string
		e    Expect
		want error
	}{
		{"the call it was made for", expect(func(*Expect) {}), nil},
		{"another tenant", expect(func(e *Expect) { e.Tenant = tenantB }), ErrAudience},
		{"another procedure", expect(func(e *Expect) { e.Procedure = procB }), ErrProcedure},
		{"expired at its expiry", expect(func(e *Expect) { e.Now = issued.Add(Life) }), ErrExpired},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := tok.Check(c.e); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestCallCheckBodyRefusesAnotherRequestAndNamesTheSpend(t *testing.T) {
	a := signerN(t, 1)
	parse := func(c CallClaims) *CallToken {
		tok, err := ParseCall(forgeCall(t, c, a, CallNamespace))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	one := parse(callClaims(t, a))
	otherBody := []byte(`{"host":"web2.example.com"}`)
	if id, err := one.CheckBody(otherBody, a.PublicKey()); !errors.Is(err, ErrBody) || id != "" {
		t.Errorf("another request: id %q, err %v, want no id and ErrBody", id, err)
	}
	id, err := one.CheckBody(requestBody, a.PublicKey())
	if err != nil {
		t.Fatalf("the request it was made for: %v", err)
	}
	if want := sshsig.SignedID(a.PublicKey(), CallNamespace, one.Message()); id != want {
		t.Errorf("spend ID = %s, want %s", id, want)
	}
	other := callClaims(t, a)
	other.Body = BodyHash(otherBody)
	otherID, err := parse(other).CheckBody(otherBody, a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if otherID == id {
		t.Error("tokens for 2 requests share a spend ID, so spending one would spend the other")
	}
}

func TestCallVerifyAcceptsOnlyASignatureInTheCallNamespace(t *testing.T) {
	v := newVerifier(t)
	a := signerN(t, 1)
	for _, c := range []struct {
		name string
		kind string
		want error
	}{
		{"a call document signed in the read namespace", "call-in-read", sshsig.ErrNamespace},
		{"a read document signed in the call namespace", "read-in-call", sshsig.ErrNamespace},
		// Last, because a broken Verify that returns a zero sshsig.Verified makes this row panic, and the rows above
		// must report first.
		{"a call document signed in the call namespace", "call", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			switch c.kind {
			case "call-in-read", "call":
				ns := Namespace
				if c.kind == "call" {
					ns = CallNamespace
				}
				tok, perr := ParseCall(forgeCall(t, callClaims(t, a), a, ns))
				if perr != nil {
					t.Fatal(perr)
				}
				_, err = tok.Verify(t.Context(), v, a.PublicKey())
			case "read-in-call":
				tok, perr := Parse(forge(t, claims(t, a), a, CallNamespace))
				if perr != nil {
					t.Fatal(perr)
				}
				_, err = tok.Verify(t.Context(), v, a.PublicKey())
			}
			if !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}
