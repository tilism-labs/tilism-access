package readauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	exampleChallenge  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	exampleSite       = "https://console.example.com"
	exampleConsoleDoc = `{"aud":"` + exampleAudience + `","chal":"` + exampleChallenge + `","exp":1800000300,"iat":1800000000,"key":"` +
		exampleFingerprint + `","path":"/servers","site":"` + exampleSite + `"}`
	exampleConsoleSum = "f26743b6e0e95063ed8bd616be27bba534d85bf64f4fd362d5e5c9fe3431c31e"
	exampleConsoleB64 = "eyJhdWQiOiIwYjljN2EwZS01ZDQxLTRjMWUtOWEzYi0yZjZkOGUxYzRhNzcgaHR0cHM6Ly9jb29yZGluYXRvci5leGFtcGxlLmNvbTo4NDQzIHNo" +
		"YTI1NjphYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwiY2hhbCI6IkFBRUNBd1FG" +
		"QmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYR0JrYUd4d2RIaDgiLCJleHAiOjE4MDAwMDAzMDAsImlhdCI6MTgwMDAwMDAwMCwia2V5IjoiU0hBMjU2Ojln" +
		"SXpzdzdyb1JkTmI4aUxGcTdTNEozWUxGTmJIaGY3S3k1RDh2K3JISVkiLCJwYXRoIjoiL3NlcnZlcnMiLCJzaXRlIjoiaHR0cHM6Ly9jb25zb2xlLmV4" +
		"YW1wbGUuY29tIn0"
)

func consoleClaims(t testing.TB, s ssh.Signer) ConsoleClaims {
	t.Helper()
	return ConsoleClaims{Aud: audience(t, tenantA), Chal: exampleChallenge, Exp: issued.Add(Life).Unix(), Iat: issued.Unix(),
		Key: ssh.FingerprintSHA256(s.PublicKey()), Path: "/servers", Site: exampleSite}
}

func siteOf(n int) string {
	const scheme = "https://"
	var b strings.Builder
	b.WriteString(scheme)
	left := n - len(scheme)
	for left > 63 {
		b.WriteString(strings.Repeat("c", 63) + ".")
		left -= 64
	}
	b.WriteString(strings.Repeat("d", left))
	return b.String()
}

func TestConsolePayloadWritesTheExampleOfSigninMdAndParseConsoleReadsItBack(t *testing.T) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(exampleKeyLine))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ConsolePayload(key, audience(t, tenantA), exampleChallenge, "/servers", exampleSite, issued)
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != exampleConsoleDoc || len(doc) != 356 {
		t.Errorf("document = %s (%d bytes); want %s (356 bytes)", doc, len(doc), exampleConsoleDoc)
	}
	if sum := sha256.Sum256(doc); hex.EncodeToString(sum[:]) != exampleConsoleSum {
		t.Errorf("SHA-256 of the document = %x; want %s", sum, exampleConsoleSum)
	}
	b64, _, _ := strings.Cut(join(doc, []byte("s")), ".")
	if b64 != exampleConsoleB64 || len(b64) != 475 {
		t.Errorf("BASE64URL(D) = %s (%d characters); want signin.md's 475", b64, len(b64))
	}
	tok, err := ParseConsole(exampleConsoleB64 + ".cw")
	if err != nil {
		t.Fatal(err)
	}
	want := ConsoleClaims{Aud: exampleAudience, Chal: exampleChallenge, Exp: 1800000300, Iat: 1800000000, Key: exampleFingerprint, Path: "/servers", Site: exampleSite}
	if tok.Claims() != want || string(tok.Message()) != exampleConsoleDoc || tok.Tenant() != tenantA {
		t.Errorf("ParseConsole read %+v and tenant %q from %s; want %+v and %s", tok.Claims(), tok.Tenant(), tok.Message(), want, tenantA)
	}
}

func TestConsoleTokenRefusesWhatSigninMdRefuses(t *testing.T) {
	a := signerN(t, 1)
	parsed := func(edit func(*ConsoleClaims)) func(*testing.T) error {
		return func(t *testing.T) error {
			c := consoleClaims(t, a)
			edit(&c)
			_, err := ParseConsole(forge(t, c, a, ConsoleNamespace))
			return err
		}
	}
	made := func(key ssh.PublicKey, edit func(*ConsoleClaims)) func(*testing.T) error {
		return func(t *testing.T) error {
			c := consoleClaims(t, a)
			edit(&c)
			_, err := ConsolePayload(key, c.Aud, c.Chal, c.Path, c.Site, issued)
			return err
		}
	}
	path := func(p string) func(*ConsoleClaims) { return func(c *ConsoleClaims) { c.Path = p } }
	signedIn := func(t *testing.T, s ssh.Signer, ns string) ([]byte, []byte) {
		t.Helper()
		payload, err := ConsolePayload(a.PublicKey(), audience(t, tenantA), exampleChallenge, "/servers", exampleSite, issued)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(s, ns, payload)
		if err != nil {
			t.Fatal(err)
		}
		return payload, sig
	}
	parsedOK := func(t *testing.T) *ConsoleToken {
		t.Helper()
		tok, err := ParseConsole(forge(t, consoleClaims(t, a), a, ConsoleNamespace))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	for _, c := range []struct {
		name string
		run  func(*testing.T) error
		want error
	}{
		{"a read token", func(t *testing.T) error {
			_, err := ParseConsole(forge(t, claims(t, a), a, ConsoleNamespace))
			return err
		}, ErrMalformed},
		{"a lifetime over 5 minutes", parsed(func(c *ConsoleClaims) { c.Exp = c.Iat + 301 }), ErrMalformed},
		{"a challenge of 31 bytes", parsed(func(c *ConsoleClaims) { c.Chal = base64.RawURLEncoding.EncodeToString(make([]byte, challengeBytes-1)) }), ErrMalformed},
		{"an empty path", parsed(path("")), ErrMalformed},
		{"a path of 129 bytes", parsed(path("/" + strings.Repeat("p", maxPath))), ErrMalformed},
		{"a path with no leading slash", parsed(path("servers")), ErrMalformed},
		{"a path that starts with 2 slashes", parsed(path("//evil.example")), ErrMalformed},
		{"a path with a space", parsed(path("/a b")), ErrMalformed},
		{"a path with a DEL byte", parsed(path("/a\x7f")), ErrMalformed},
		{`a path with "`, parsed(path(`/a"`)), ErrMalformed},
		{"a path with #", parsed(path("/a#b")), ErrMalformed},
		{`a path with \`, parsed(path(`/a\b`)), ErrMalformed},
		{"a site in another spelling", parsed(func(c *ConsoleClaims) { c.Site = exampleSite + ":443" }), ErrMalformed},
		// ParseConsole's decoder refuses a string over 224 bytes before the grammar, so only ConsolePayload shows the cap.
		{"a site of 225 bytes, made", made(a.PublicKey(), func(c *ConsoleClaims) { c.Site = siteOf(policydoc.MaxConsoleURL + 1) }), ErrMalformed},
		{"a path with no leading slash, made", made(a.PublicKey(), path("servers")), ErrMalformed},
		{"no key, made", made(nil, func(*ConsoleClaims) {}), ErrMalformed},
		{"a zero time, made", func(t *testing.T) error {
			_, err := ConsolePayload(a.PublicKey(), audience(t, tenantA), exampleChallenge, "/servers", exampleSite, time.Time{})
			return err
		}, ErrMalformed},
		{"a payload that is a read token's, assembled", func(t *testing.T) error {
			read := claims(t, a)
			payload := mustEncode(t, &read)
			_, err := AssembleConsole(a.PublicKey(), payload, []byte("s"))
			return err
		}, ErrMalformed},
		{"a signature in the read namespace, assembled", func(t *testing.T) error {
			payload, sig := signedIn(t, a, Namespace)
			_, err := AssembleConsole(a.PublicKey(), payload, sig)
			return err
		}, sshsig.ErrNamespace},
		{"another tenant", func(t *testing.T) error {
			return parsedOK(t).CheckAudience(tenantB, []*svc.Service{service(t, "ab")})
		}, ErrAudience},
		{"expired at its expiry", func(t *testing.T) error { return parsedOK(t).CheckTime(issued.Add(Life)) }, ErrExpired},
		{"a signature in the read namespace, verified", func(t *testing.T) error {
			tok, err := ParseConsole(forge(t, consoleClaims(t, a), a, Namespace))
			if err != nil {
				t.Fatal(err)
			}
			_, err = tok.Verify(t.Context(), newVerifier(t), a.PublicKey())
			return err
		}, sshsig.ErrNamespace},
		// Last, because a broken Verify that returns a zero sshsig.Verified makes this row panic, and the rows above
		// must report first.
		{"the token of the named key, signed in the console namespace", func(t *testing.T) error {
			payload, sig := signedIn(t, a, ConsoleNamespace)
			token, err := AssembleConsole(a.PublicKey(), payload, sig)
			if err != nil {
				return err
			}
			tok, err := ParseConsole(token)
			if err != nil {
				return err
			}
			if err := tok.CheckAudience(tenantA, []*svc.Service{service(t, "ab")}); err != nil {
				return err
			}
			if err := tok.CheckTime(issued.Add(Life - time.Second)); err != nil {
				return err
			}
			got, err := tok.Verify(t.Context(), newVerifier(t), a.PublicKey())
			if err == nil && ssh.FingerprintSHA256(got.Key()) != tok.Claims().Key {
				t.Errorf("Verify accepted %v, not the named key", got)
			}
			return err
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(t); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}
