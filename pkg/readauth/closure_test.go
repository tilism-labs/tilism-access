package readauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
	"github.com/tilism-labs/tilism-access/testvectors"
)

var exampleClosureHead = Named{Head: "sha256:" + strings.Repeat("cd", 32), Version: 7}

const (
	exampleClosureDoc = `{"aud":"` + exampleAudience + `","exp":1800000300,"head":"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",` +
		`"iat":1800000000,"version":7}`
	exampleClosureSum = "c3487882ee19db552eb84a045ab81fbb146e18df364c7aa69463b1a39d2f5c30"
)

func closureClaims(t testing.TB, tenant string) ClosureClaims {
	t.Helper()
	return ClosureClaims{Aud: audience(t, tenant), Exp: issued.Add(Life).Unix(), Head: exampleClosureHead.Head, Iat: issued.Unix(), Version: exampleClosureHead.Version}
}

func keyLine(t testing.TB, n byte) string {
	t.Helper()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signerN(t, n).PublicKey())))
}

func anchorOf(t testing.TB, ns ...byte) Named {
	t.Helper()
	lines := make([]string, len(ns))
	for i, n := range ns {
		lines[i] = keyLine(t, n)
	}
	named, err := NamedAnchor(policydoc.Anchor{Keys: lines, Threshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	return named
}

func policyHead(t testing.TB, version uint64, previous string, ns ...byte) (Named, string) {
	t.Helper()
	admins := make([]policydoc.AdminKey, len(ns))
	for i, n := range ns {
		admins[i] = policydoc.AdminKey{Key: keyLine(t, n), Label: "device-" + string('a'+rune(i)), Kind: "se"}
	}
	d := policydoc.Doc{Tenant: tenantA, Version: version, Previous: previous, Expires: 2_000_000_000, AdminKeys: policydoc.NewList(admins...), AdminThreshold: 1}
	raw, err := policydoc.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	hash := policydoc.Hash(raw)
	return Named{Head: hash, Version: version}, hash
}

func TestClosurePayloadWritesTheExampleOfSigninMdAndCheckAcceptsIt(t *testing.T) {
	doc, err := ClosurePayload(audience(t, tenantA), exampleClosureHead, issued)
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != exampleClosureDoc || len(doc) != 282 {
		t.Errorf("document = %s (%d bytes); want %s (282 bytes)", doc, len(doc), exampleClosureDoc)
	}
	if sum := sha256.Sum256(doc); hex.EncodeToString(sum[:]) != exampleClosureSum {
		t.Errorf("SHA-256 of the document = %x; want %s", sum, exampleClosureSum)
	}
	c, err := ParseClosure([]byte(exampleClosureDoc))
	if err != nil {
		t.Fatal(err)
	}
	want := ClosureClaims{Aud: exampleAudience, Exp: 1800000300, Head: exampleClosureHead.Head, Iat: 1800000000, Version: 7}
	if !reflect.DeepEqual(c.Claims(), want) || c.Tenant() != tenantA {
		t.Errorf("ParseClosure read %+v and tenant %q; want %+v and %s", c.Claims(), c.Tenant(), want, tenantA)
	}
	if err := c.Check(tenantA, []*svc.Service{service(t, "ab")}, exampleClosureHead, issued); err != nil {
		t.Errorf("Check = %v", err)
	}
}

func TestTheLargestClosuresAreSigninMdsSizesAndParse(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	aud := tenantA + " https://" + strings.Repeat("a", maxAudience-len(tenantA)-len(pin)-2-len("https://")) + " " + pin
	sixteen := make([]byte, maxClosureAnchor)
	for i := range sixteen {
		sixteen[i] = byte(i + 1)
	}
	for _, c := range []struct {
		name  string
		named Named
		size  int
	}{
		{"the head form", Named{Head: exampleClosureHead.Head, Version: canon.MaxSafeInt}, 390},
		{"the anchor form", anchorOf(t, sixteen...), 1141},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc, err := ClosurePayload(aud, c.named, time.Unix(-canon.MaxSafeInt, 0))
			if err != nil {
				t.Fatal(err)
			}
			if len(doc) != c.size {
				t.Errorf("the largest closure is %d bytes, want signin.md's %d", len(doc), c.size)
			}
			if _, err := ParseClosure(doc); err != nil {
				t.Errorf("ParseClosure = %v", err)
			}
		})
	}
}

func TestClosureRefusesWhatSigninMdRefuses(t *testing.T) {
	services := []*svc.Service{service(t, "ab")}
	parsed := func(edit func(*ClosureClaims)) func(*testing.T) error {
		return func(t *testing.T) error {
			c := closureClaims(t, tenantA)
			edit(&c)
			_, err := ParseClosure(mustEncode(t, &c))
			return err
		}
	}
	anchorForm := func(prints ...string) func(*ClosureClaims) {
		return func(c *ClosureClaims) { c.Head, c.Version, c.Anchor = "", 0, prints }
	}
	checked := func(tenant string, named, stored Named, now time.Time) func(*testing.T) error {
		return func(t *testing.T) error {
			doc, err := ClosurePayload(audience(t, tenant), named, issued)
			if err != nil {
				t.Fatal(err)
			}
			c, err := ParseClosure(doc)
			if err != nil {
				t.Fatal(err)
			}
			return c.Check(tenantA, services, stored, now)
		}
	}
	v6, v6Hash := policyHead(t, 6, policydoc.Hash([]byte("v5")), 1, 2, 3)
	v7, _ := policyHead(t, 7, v6Hash, 1, 2)
	anchor := anchorOf(t, 1, 2)
	seventeen := slices.Repeat([]string{anchor.Anchor[0]}, maxClosureAnchor+1)
	for _, c := range []struct {
		name string
		run  func(*testing.T) error
		want error
	}{
		{"a closure with the key field of a token", func(t *testing.T) error {
			type withKey struct {
				Aud     string `bundle:"aud"`
				Exp     int64  `bundle:"exp"`
				Head    string `bundle:"head"`
				Iat     int64  `bundle:"iat"`
				Key     string `bundle:"key"`
				Version uint64 `bundle:"version"`
			}
			c := closureClaims(t, tenantA)
			_, err := ParseClosure(mustEncode(t, &withKey{Aud: c.Aud, Exp: c.Exp, Head: c.Head, Iat: c.Iat, Key: anchor.Anchor[0], Version: c.Version}))
			return err
		}, ErrMalformed},
		{"a lifetime of 301 seconds", parsed(func(c *ClosureClaims) { c.Exp = c.Iat + 301 }), ErrMalformed},
		{"a document of 2,049 bytes", func(*testing.T) error {
			_, err := ParseClosure(bytes.Repeat([]byte{' '}, maxClosureDoc+1))
			return err
		}, canon.ErrLimit},
		{"a closure of both forms", parsed(func(c *ClosureClaims) { c.Anchor = anchor.Anchor }), ErrMalformed},
		{"a head with no version", parsed(func(c *ClosureClaims) { c.Version = 0 }), ErrMalformed},
		{"a head in upper-case hex", parsed(func(c *ClosureClaims) { c.Head = strings.ToUpper(c.Head) }), ErrMalformed},
		{"an anchor of 17 fingerprints", parsed(anchorForm(seventeen...)), ErrMalformed},
		{"an anchor that names a key line in place of a fingerprint", parsed(anchorForm(keyLine(t, 1))), ErrMalformed},
		{"ClosurePayload of a named of neither form", func(t *testing.T) error {
			_, err := ClosurePayload(audience(t, tenantA), Named{}, issued)
			return err
		}, ErrMalformed},
		{"a valid closure of tenant B checked for tenant A", checked(tenantB, exampleClosureHead, exampleClosureHead, issued), ErrAudience},
		{"a closure checked at its expiry", checked(tenantA, exampleClosureHead, exampleClosureHead, issued.Add(Life)), ErrExpired},
		{"a closure of the head that the previous release stored, before a publish that dropped a key", checked(tenantA, v6, v7, issued), ErrHead},
		{"a closure that names the stored version with another head's hash", checked(tenantA, Named{Head: v6.Head, Version: v7.Version}, v7, issued), ErrHead},
		{"a closure that names the stored head's hash with another version", checked(tenantA, Named{Head: v7.Head, Version: v6.Version}, v7, issued), ErrHead},
		{"a closure of the anchor form checked for a tenant with neither form", checked(tenantA, anchor, Named{}, issued), ErrHead},
		{"a closure of the stored head checked for a stored state with an anchor besides", checked(tenantA, v7, Named{Head: v7.Head, Version: v7.Version, Anchor: anchor.Anchor}, issued), ErrHead},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(t); !errors.Is(err, c.want) {
				t.Errorf("err = %v; want %v", err, c.want)
			}
		})
	}
}

var closureCorpusIDs = []string{
	"closure-accept-head",
	"closure-refuse-anchor",
	"closure-refuse-both-forms",
	"closure-refuse-life-301",
	"closure-refuse-other-tenant",
	"closure-refuse-previous-head",
	"closure-refuse-unknown-field",
}

var closureCorpusSentinels = map[string]error{
	"Malformed":   ErrMalformed,
	"Audience":    ErrAudience,
	"Expired":     ErrExpired,
	"NotYetValid": ErrNotYetValid,
	"Head":        ErrHead,
}

func TestTheClosureCorpusIsCheckedAsItWasRecorded(t *testing.T) {
	cases, err := testvectors.Load("closure")
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(cases))
	for i, c := range cases {
		ids[i] = c.ID
	}
	if !slices.Equal(ids, closureCorpusIDs) {
		t.Fatalf("the closure family holds %v; want %v", ids, closureCorpusIDs)
	}
	s, err := svc.New(testvectors.ClosureServiceURL, testvectors.ClosureServicePin, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			stored, err := c.ClosureStored()
			if err != nil {
				t.Fatal(err)
			}
			want, known := closureCorpusSentinels[c.Reason]
			if (c.Want == testvectors.Refuse) != known || (c.Want != testvectors.Refuse && c.Want != testvectors.Accept) {
				t.Fatalf("the case wants %q with the reason %q, which this test can't check", c.Want, c.Reason)
			}
			closure, err := ParseClosure(c.File("msg"))
			if err == nil {
				err = closure.Check(testvectors.ClosureTenant, []*svc.Service{s}, Named{Head: stored.Head, Version: stored.Version, Anchor: stored.Anchor},
					time.Unix(testvectors.ClosureNow, 0))
			}
			if (want == nil && err != nil) || !errors.Is(err, want) {
				t.Errorf("the check = %v; want %s %v", err, c.Want, want)
			}
		})
	}
}
