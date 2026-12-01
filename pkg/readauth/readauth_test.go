package readauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

func withDoc(t *testing.T, token string, edit func(doc string) string) string {
	t.Helper()
	a, b, _ := strings.Cut(token, ".")
	doc, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(edit(string(doc)))) + "." + b
}

func TestMakeWritesTheDocumentTheDesignDocFixes(t *testing.T) {
	s := signerN(t, 1)
	aud := audience(t, tenantA)
	if want := tenantA + " https://coordinator.example.com:8443 sha256:" + strings.Repeat("ab", 32); aud != want {
		t.Fatalf("Audience = %q, want %q", aud, want)
	}
	header, err := Make(s, aud, procA, issued)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Parse(header)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"aud":"` + aud + `","exp":1800000300,"iat":1800000000,"key":"` + ssh.FingerprintSHA256(s.PublicKey()) + `","proc":"` + procA + `"}`
	if got := string(tok.Message()); got != want {
		t.Errorf("document = %s, want %s", got, want)
	}
	if got := tok.Claims(); got.Key != ssh.FingerprintSHA256(s.PublicKey()) || got.Aud != aud || got.Proc != procA {
		t.Errorf("claims = %+v", got)
	}
}

func TestMakeRefusesWhatParseWouldRefuse(t *testing.T) {
	if _, err := Make(signerN(t, 1), audience(t, tenantA), "ListHosts", issued); !errors.Is(err, ErrMalformed) {
		t.Fatalf("Make with a procedure that has no service: err = %v, want ErrMalformed", err)
	}
}

func TestAudienceRefusesWhatItCannotWrite(t *testing.T) {
	long, err := svc.New("https://"+strings.Repeat("a", 60)+"."+strings.Repeat("b", 60)+".example.com", "sha256:"+strings.Repeat("ab", 32), "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, tenant string
		service      *svc.Service
	}{
		{"tenant is not lower case", strings.ToUpper(tenantA), service(t, "ab")},
		{"no coordination service", tenantA, nil},
		{"zero coordination service", tenantA, new(svc.Service)},
		{"audience over the cap", tenantA, long},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Audience(c.tenant, c.service); !errors.Is(err, ErrAudience) {
				t.Errorf("err = %v, want ErrAudience", err)
			}
		})
	}
}

func TestParseRefusesWhatIsNotTheOneSpellingOfAToken(t *testing.T) {
	s := signerN(t, 1)
	good := forge(t, claims(t, s), s, Namespace)
	if _, err := Parse(good); err != nil {
		t.Fatalf("the token every row starts from: %v", err)
	}
	docB64, sigB64, _ := strings.Cut(good, ".")
	with := func(edit func(*Claims)) string {
		c := claims(t, s)
		edit(&c)
		return forge(t, c, s, Namespace)
	}
	for _, ok := range []string{"cw", "----", "____", base64.RawURLEncoding.EncodeToString(make([]byte, 4096))} {
		if _, err := Parse(docB64 + "." + ok); err != nil {
			t.Fatalf("the signature part %.20q, in its one spelling: %v", ok, err)
		}
	}
	for _, c := range []struct {
		name, header string
		why          error
	}{
		{"empty signature", docB64 + ".", nil},
		{"a second dot", good + ".AA", nil},
		{"= padding on the signature", docB64 + ".cw==", nil},
		{"+ in the signature, where the URL alphabet has -", docB64 + ".++++", nil},
		{"/ in the signature, where the URL alphabet has _", docB64 + ".////", nil},
		{"a non-zero trailing bit in the signature", docB64 + ".cx", nil},
		{"a non-zero trailing bit in the document", nonZeroTrailingBit(t, s), nil},
		{"a key repeated", withDoc(t, good, func(d string) string { return strings.Replace(d, `"exp":`, `"exp":1,"exp":`, 1) }), canon.ErrDuplicateKey},
		{"a field missing", withDoc(t, good, func(d string) string { before, _, _ := strings.Cut(d, `,"proc"`); return before + "}" }), canon.ErrMissingField},
		{"a string where a number is", withDoc(t, good, func(d string) string { return strings.Replace(d, `"exp":1800000300`, `"exp":"1800000300"`, 1) }), canon.ErrFieldType},
		{"a key over 8 bytes", withDoc(t, good, func(d string) string { return strings.Replace(d, `"proc":`, `"proc12345":`, 1) }), canon.ErrLimit},
		{"a string over 224 bytes", with(func(c *Claims) { c.Proc = "/a.b.Svc/" + strings.Repeat("M", maxAudience-8) }), canon.ErrLimit},
		{"signature over 4 KiB", docB64 + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 4097)), nil},
		{"line break inside the document part", docB64[:10] + "\n" + docB64[10:] + "." + sigB64, nil},
		{"document with whitespace", withDoc(t, good, func(d string) string { return strings.Replace(d, `,"exp"`, `, "exp"`, 1) }), nil},
		{"audience with 2 fields", with(func(c *Claims) { c.Aud = tenantA + " https://coordinator.example.com:8443" }), nil},
		{"tenant of the wrong length", with(func(c *Claims) { c.Aud = strings.Replace(c.Aud, tenantA, tenantA[:35], 1) }), nil},
		{"tenant in upper case", with(func(c *Claims) { c.Aud = strings.Replace(c.Aud, tenantA, strings.ToUpper(tenantA), 1) }), nil},
		{"tenant without its hyphens", with(func(c *Claims) { c.Aud = strings.Replace(c.Aud, tenantA, strings.ReplaceAll(tenantA, "-", "a"), 1) }), nil},
		{"audience URL that is not https", with(func(c *Claims) { c.Aud = strings.Replace(c.Aud, "https://", "http://", 1) }), nil},
		{"audience pin in another spelling", with(func(c *Claims) { c.Aud = c.Aud[:len(c.Aud)-64] + strings.ToUpper(c.Aud[len(c.Aud)-64:]) }), nil},
		{"key without the SHA256 prefix", with(func(c *Claims) { c.Key = strings.TrimPrefix(c.Key, "SHA256:") }), nil},
		{"key of the wrong length", with(func(c *Claims) { c.Key = "SHA256:abc" }), nil},
		{"procedure without a method", with(func(c *Claims) { c.Proc = "/tilism.access.owner.v1.OwnerService" }), nil},
		{"procedure without a leading slash", with(func(c *Claims) { c.Proc = strings.TrimPrefix(c.Proc, "/") }), nil},
		{"procedure in no package", with(func(c *Claims) { c.Proc = "/v1/hosts" }), nil},
		{"procedure with a character outside the names", with(func(c *Claims) { c.Proc = "/a.b.Svc/Do It" }), nil},
		{"procedure over 128 bytes", with(func(c *Claims) { c.Proc = "/a.b.Svc/" + strings.Repeat("M", maxProcedure) }), nil},
		{"lifetime of 0", with(func(c *Claims) { c.Exp = c.Iat }), nil},
		{"lifetime over 5 minutes", with(func(c *Claims) { c.Exp = c.Iat + 301 }), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(c.header)
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("err = %v, want ErrMalformed", err)
			}
			if c.why != nil && !errors.Is(err, c.why) {
				t.Errorf("err = %v, want it to wrap %v", err, c.why)
			}
		})
	}
}

func nonZeroTrailingBit(t *testing.T, s ssh.Signer) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for pad := range 3 {
		c := claims(t, s)
		c.Proc += strings.Repeat("x", pad)
		docB64, sigB64, _ := strings.Cut(forge(t, c, s, Namespace), ".")
		if len(docB64)%4 == 0 {
			continue
		}
		last := strings.IndexByte(alphabet, docB64[len(docB64)-1])
		bent := docB64[:len(docB64)-1] + alphabet[last+1:last+2]
		want, err1 := base64.RawURLEncoding.DecodeString(docB64)
		got, err2 := base64.RawURLEncoding.DecodeString(bent)
		if err1 != nil || err2 != nil || !bytes.Equal(want, got) {
			t.Fatalf("the document part with a trailing bit set is not the same bytes: %v, %v", err1, err2)
		}
		return bent + "." + sigB64
	}
	t.Fatal("no document of the padded lengths has unused bits")
	return ""
}

func TestTheLimitsOfADocumentAreTheSpecsAndItsLargestLegalFormFitsThem(t *testing.T) {
	s := signerN(t, 1)
	pin := "sha256:" + strings.Repeat("ab", 32)
	url := "https://" + strings.Repeat("a", maxAudience-len(tenantA)-len(pin)-2-len("https://"))
	read := Claims{Aud: tenantA + " " + url + " " + pin, Exp: canon.MaxSafeInt, Iat: canon.MaxSafeInt - int64(Life/time.Second),
		Key: ssh.FingerprintSHA256(s.PublicKey()), Proc: "/a.b.Svc/" + strings.Repeat("M", maxProcedure-len("/a.b.Svc/"))}
	call := CallClaims{Aud: read.Aud, Body: BodyHash(requestBody), Exp: read.Exp, Iat: read.Iat, Key: read.Key, Proc: read.Proc}
	console := ConsoleClaims{Aud: read.Aud, Chal: exampleChallenge, Exp: -canon.MaxSafeInt + int64(Life/time.Second), Iat: -canon.MaxSafeInt,
		Key: read.Key, Path: "/" + strings.Repeat("p", maxPath-1), Site: siteOf(policydoc.MaxConsoleURL)}
	if maxAudience != commonv1.MaxAudienceBytes {
		t.Fatalf("maxAudience is %d, but the FetchRequest audience is capped at %d", maxAudience, commonv1.MaxAudienceBytes)
	}
	if n := len(mustEncode(t, &console)); n != 766 {
		t.Fatalf("the largest console document is %d bytes, want signin.md's 766", n)
	}
	if len(read.Aud) != maxAudience || len(read.Proc) != maxProcedure {
		t.Fatalf("the claims are %d and %d bytes, want the caps %d and %d", len(read.Aud), len(read.Proc), maxAudience, maxProcedure)
	}
	for _, c := range []struct {
		name   string
		got    canon.Limits
		want   canon.Limits
		parse  func() error
		length func() (int, error)
	}{
		{"read token", limits, canon.Limits{MaxBytes: 512, MaxDepth: 1, MaxKey: 8, MaxString: 224, MaxEntries: 5, MaxValues: 6, MaxHeld: 4096},
			func() error { _, err := Parse(forge(t, read, s, Namespace)); return err },
			func() (int, error) { return canon.Decode(mustEncode(t, &read), limits, new(Claims)) }},
		{"call token", callLimits, canon.Limits{MaxBytes: 640, MaxDepth: 1, MaxKey: 8, MaxString: 224, MaxEntries: 6, MaxValues: 7, MaxHeld: 4096},
			func() error { _, err := ParseCall(forge(t, call, s, CallNamespace)); return err },
			func() (int, error) { return canon.Decode(mustEncode(t, &call), callLimits, new(CallClaims)) }},
		{"console token", consoleLimits, canon.Limits{MaxBytes: 768, MaxDepth: 1, MaxKey: 8, MaxString: 224, MaxEntries: 7, MaxValues: 8, MaxHeld: 4096},
			func() error { _, err := ParseConsole(forge(t, console, s, ConsoleNamespace)); return err },
			func() (int, error) { return canon.Decode(mustEncode(t, &console), consoleLimits, new(ConsoleClaims)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.got != c.want {
				t.Errorf("limits = %+v, want %+v", c.got, c.want)
			}
			if err := c.parse(); err != nil {
				t.Errorf("the largest legal document: %v", err)
			}
			if charged, err := c.length(); err != nil || charged > c.want.MaxHeld {
				t.Errorf("the largest legal document charged %d bytes with err %v, want at most the 4 KiB cap", charged, err)
			}
		})
	}
}

func mustEncode(t *testing.T, v any) []byte {
	t.Helper()
	doc, err := canon.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestTheCapsOnADocumentAreEnforcedAtEachLayer(t *testing.T) {
	for _, c := range []struct {
		name   string
		cap    int
		parsed int
		limit  canon.Limits
	}{{"read token", 512, maxDoc, limits}, {"call token", 640, maxCallDoc, callLimits}, {"console token", 768, maxConsoleDoc, consoleLimits}} {
		t.Run(c.name, func(t *testing.T) {
			for _, over := range []bool{false, true} {
				n := c.cap
				if over {
					n++
				}
				part := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{' '}, n))
				_, headerErr := decode64(part, c.parsed)
				_, docErr := canon.Decode(bytes.Repeat([]byte{' '}, n), c.limit, new(Claims))
				if (headerErr != nil) != over || errors.Is(docErr, canon.ErrLimit) != over {
					t.Errorf("a document of %d bytes: the header check gave %v and the decoder %v, want a refusal of each only over %d bytes", n, headerErr, docErr, c.cap)
				}
			}
		})
	}
}

func TestCheckHoldsTheClaimsToThisCall(t *testing.T) {
	s := signerN(t, 1)
	tok, err := Parse(forge(t, claims(t, s), s, Namespace))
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
		{"the last second", expect(func(e *Expect) { e.Now = issued.Add(Life - time.Second) }), nil},
		{"a clock 30 s behind the issuer", expect(func(e *Expect) { e.Now = issued.Add(-Skew) }), nil},
		{"the old pin of a rollout", expect(func(e *Expect) { e.Services = []*svc.Service{service(t, "cd"), service(t, "ab")} }), nil},
		{"the tenant header names another tenant", expect(func(e *Expect) { e.Tenant = tenantB }), ErrAudience},
		{"another pin", expect(func(e *Expect) { e.Services = []*svc.Service{service(t, "cd")} }), ErrAudience},
		{"another procedure", expect(func(e *Expect) { e.Procedure = procB }), ErrProcedure},
		{"expired at its expiry", expect(func(e *Expect) { e.Now = issued.Add(Life) }), ErrExpired},
		{"issued 31 s ahead of the clock", expect(func(e *Expect) { e.Now = issued.Add(-Skew - time.Second) }), ErrNotYetValid},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := tok.Check(c.e); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestVerifyAcceptsOnlyTheKeyTheTokenNames(t *testing.T) {
	v := newVerifier(t)
	a, b := signerN(t, 1), signerN(t, 2)
	for _, c := range []struct {
		name   string
		header string
		key    ssh.PublicKey
		want   error
	}{
		{"the coordinator trusts no key of that fingerprint", forge(t, claims(t, a), a, Namespace), nil, sshsig.ErrUntrustedKey},
		{"the key given is not the named one", forge(t, claims(t, a), a, Namespace), b.PublicKey(), ErrKey},
		{"another key signed what names this one", forge(t, claims(t, a), b, Namespace), a.PublicKey(), sshsig.ErrUntrustedKey},
		{"signed in another namespace", forge(t, claims(t, a), a, "tlmaccess-console"), a.PublicKey(), sshsig.ErrNamespace},
		// Last, because a broken Verify that returns a zero sshsig.Verified makes this row panic, and the rows above
		// must report first.
		{"the named key signed it", forge(t, claims(t, a), a, Namespace), a.PublicKey(), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			tok, err := Parse(c.header)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tok.Verify(t.Context(), v, c.key)
			if c.want == nil {
				if err != nil || ssh.FingerprintSHA256(got.Key()) != tok.Claims().Key {
					t.Errorf("Verify = %v, %v", got, err)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

type recorder struct {
	keys      []ssh.PublicKey
	namespace string
	msg       []byte
	armored   [][]byte
	need      int
}

var errGate = errors.New("the gate refused")

func (r *recorder) VerifyAll(_ context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error) {
	r.keys, r.namespace, r.msg, r.armored, r.need = keys, namespace, msg, armored, need
	return sshsig.Verified{}, errGate
}

func TestVerifyAsksTheVerifierItWasGivenForExactlyTheTokensSignature(t *testing.T) {
	a := signerN(t, 1)
	tok, err := Parse(forge(t, claims(t, a), a, Namespace))
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	if _, err := tok.Verify(t.Context(), &r, a.PublicKey()); !errors.Is(err, errGate) {
		t.Fatalf("err = %v, want the gate's refusal", err)
	}
	if len(r.keys) != 1 || !bytes.Equal(r.keys[0].Marshal(), a.PublicKey().Marshal()) || r.namespace != Namespace || r.need != 1 ||
		!bytes.Equal(r.msg, tok.Message()) || len(r.armored) != 1 || !bytes.Equal(r.armored[0], tok.sig) {
		t.Errorf("the verifier was asked %+v, want the named key alone, %s, the document, the signature and 1 signer", r, Namespace)
	}
}

func TestCacheKeyCoversTheSignatureAsWellAsTheDocument(t *testing.T) {
	a, b := signerN(t, 1), signerN(t, 2)
	good := forge(t, claims(t, a), a, Namespace)
	docB64, _, _ := strings.Cut(good, ".")
	_, otherSig, _ := strings.Cut(forge(t, claims(t, b), b, Namespace), ".")
	real, err := Parse(good)
	if err != nil {
		t.Fatal(err)
	}
	junk, err := Parse(docB64 + "." + otherSig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(real.Message(), junk.Message()) {
		t.Fatal("the 2 tokens do not share a document")
	}
	if real.CacheKey() == junk.CacheKey() {
		t.Error("2 tokens with 1 document and 2 signatures share a CacheKey, so a cached acceptance would answer a junk signature")
	}
	if want := sha256.Sum256([]byte(good)); real.CacheKey() != want {
		t.Errorf("CacheKey is not the SHA-256 of the header value as it arrived")
	}
}
