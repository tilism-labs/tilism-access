package readauth

import (
	"errors"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

func googleAdd(t testing.TB) MethodChange {
	t.Helper()
	return MethodChange{Aud: audience(t, tenantA), Change: "5f2b8c1d9e7a4036b1c2d3e4f5a69788", Email: "owner@example.com",
		Exp: issued.Add(Life).Unix(), Iat: issued.Unix(), Op: OpAdd, Provider: names.MethodGoogle, Subject: "110169484474386276334"}
}

func passkeyRemove(t testing.TB) MethodChange {
	t.Helper()
	//nolint:gosec // G101: signin.md's example passkey, a credential ID and a public key's hash that hold no secret
	return MethodChange{Aud: audience(t, tenantA), Change: "c0ffee00c0ffee00c0ffee00c0ffee00", Credential: "AAECAwQFBgcICQoLDA0ODw",
		Exp: issued.Add(Life).Unix(), Iat: issued.Unix(), KeyHash: "sha256:dbe9294bd0f0c2a9d0fec4885af43d4726b4447ade7d23d9e42849542af5a881",
		Op: OpRemove, Provider: names.MethodPasskey}
}

// raw is c as canonical JSON with none of the method change's rules applied, so that a test can hand
// [ParseMethodChange] a document that breaks 1 of them.
func raw(t testing.TB, c MethodChange) []byte {
	t.Helper()
	b, err := canon.Encode(&c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMethodChangeRefusesWhatSigninMdRefuses(t *testing.T) {
	for _, base := range []MethodChange{googleAdd(t), passkeyRemove(t)} {
		if _, err := ParseMethodChange(raw(t, base)); err != nil {
			t.Fatalf("a valid %s %s is refused: %v", base.Op, base.Provider, err)
		}
	}
	// oversized is a passkey removal of exactly MaxMethodChange+1 bytes whose only other fault is a credential over its
	// grammar, so that a size check after the fields are read refuses it for the credential instead.
	oversized := func(t *testing.T) []byte {
		c := passkeyRemove(t)
		c.Credential += strings.Repeat("A", MaxMethodChange+1-len(raw(t, c)))
		b := raw(t, c)
		if len(b) != MaxMethodChange+1 {
			t.Fatalf("the oversized document is %d bytes", len(b))
		}
		return b
	}
	parsed := func(base func(testing.TB) MethodChange, edit func(*MethodChange)) func(*testing.T) (MethodChange, error) {
		return func(t *testing.T) (MethodChange, error) {
			c := base(t)
			edit(&c)
			_, err := ParseMethodChange(raw(t, c))
			return c, err
		}
	}
	for _, c := range []struct {
		name string
		run  func(*testing.T) (MethodChange, error)
		want error
	}{
		{"2,049 bytes, refused before any field is read", func(t *testing.T) (MethodChange, error) {
			_, err := ParseMethodChange(oversized(t))
			return MethodChange{}, err
		}, canon.ErrLimit},
		{"a github add with an email", parsed(googleAdd, func(c *MethodChange) {
			c.Provider, c.Subject = names.MethodGitHub, "583231"
		}), ErrMalformed},
		{"a disable-providers with a provider", parsed(googleAdd, func(c *MethodChange) {
			*c = MethodChange{Aud: c.Aud, Change: c.Change, Exp: c.Exp, Iat: c.Iat, Op: OpDisableProviders, Provider: names.MethodGoogle}
		}), ErrMalformed},
		{"a passkey removal without key_hash", parsed(passkeyRemove, func(c *MethodChange) { c.KeyHash = "" }), ErrMalformed},
		{"a GitHub subject with a leading zero", parsed(googleAdd, func(c *MethodChange) {
			c.Provider, c.Subject, c.Email = names.MethodGitHub, "0123", ""
		}), ErrMalformed},
		{"an email of 2 @ encoded", func(t *testing.T) (MethodChange, error) {
			c := googleAdd(t)
			c.Email = "a@b@c"
			_, err := c.Encode()
			return c, err
		}, ErrMalformed},
		{"a login of 40 characters", parsed(googleAdd, func(c *MethodChange) {
			c.Provider, c.Subject, c.Email, c.Login = names.MethodGitHub, "583231", "", strings.Repeat("a", 40)
		}), ErrMalformed},
		{"a credential of 1,366 characters", parsed(passkeyRemove, func(c *MethodChange) { c.Credential = strings.Repeat("A", 1366) }), ErrMalformed},
		{"a change with an upper-case digit", parsed(googleAdd, func(c *MethodChange) { c.Change = "5F2b8c1d9e7a4036b1c2d3e4f5a69788" }), ErrMalformed},
		{"a lifetime of 301 seconds", parsed(googleAdd, func(c *MethodChange) { c.Exp = c.Iat + 301 }), ErrMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc, err := c.run(t)
			if !errors.Is(err, ErrMalformed) || !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v wrapped in ErrMalformed", err, c.want)
			}
			for _, v := range []string{doc.Subject, doc.Email, doc.Login, doc.Credential} {
				if v != "" && strings.Contains(err.Error(), v) {
					t.Errorf("the refusal %q holds the document's value %q", err, v)
				}
			}
		})
	}
}
