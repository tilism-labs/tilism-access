package agentdoc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var longHost = strings.Repeat("a", 31) + "." + strings.Repeat("a", 29) + ".aa"

func seededSigner(t testing.TB, seed byte) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func agentSigner(t testing.TB) ssh.Signer { return seededSigner(t, seedAgent) }

func keyLine(s ssh.Signer, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func longKeyLine(s ssh.Signer) string {
	return keyLine(s, strings.Repeat("a", names.MaxKeyLine-len(keyLine(s, ""))-1))
}

const (
	seedAgent  = 0
	seedInvite = 1
	seedOther  = 2
	seedAdmin  = 3
)

func baseInvite(t testing.TB) Invite {
	return Invite{
		Agent: "agent-m", Expires: 1_700_000_900, InviteID: strings.Repeat("1f", 16), InviteKey: keyLine(seededSigner(t, seedInvite), ""),
		Tenant: baseAsk().Tenant, TS: 1_700_000_000,
	}
}

func baseJoin(t testing.TB) Join {
	i := baseInvite(t)
	return Join{AgentKey: keyLine(seededSigner(t, seedAgent), ""), InviteID: i.InviteID, Tenant: i.Tenant, TS: i.TS + 100}
}

func baseAsk() Ask {
	return Ask{
		Account: "deploy", Agent: "agent-m", Host: "s2", ID: strings.Repeat("0f", 16),
		Tenant: "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77", TS: 1_700_000_000, TTL: 3600,
	}
}

func baseRequest() Request {
	a := baseAsk()
	return Request{Account: a.Account, Agent: a.Agent, Host: a.Host, ID: a.ID, Reason: "rotate the logs of s2", Tenant: a.Tenant, TS: a.TS, TTL: a.TTL}
}

func quotes(n int) string { return strings.Repeat(`"`, n) }

func largestRequest() Request {
	return Request{
		Account: strings.Repeat("a", 32), Agent: strings.Repeat("a", 32), CIToken: strings.Repeat("a", names.MaxCIToken), Command: quotes(200),
		Host: longHost, ID: baseAsk().ID, Reason: quotes(maxReason), Tenant: baseAsk().Tenant, TS: canon.MaxSafeInt, TTL: policydoc.MaxTTL,
	}
}

func largestAsk() Ask {
	r := largestRequest()
	return Ask{Account: r.Account, Agent: r.Agent, Command: r.Command, Host: r.Host, ID: r.ID, Tenant: r.Tenant, TS: r.TS, TTL: r.TTL}
}

func largestInvite(t testing.TB) Invite {
	return Invite{
		Agent: strings.Repeat("a", 32), Expires: canon.MaxSafeInt, InviteID: baseAsk().ID, InviteKey: longKeyLine(seededSigner(t, seedInvite)),
		Tenant: baseAsk().Tenant, TS: canon.MaxSafeInt - MaxInviteLife,
	}
}

// longestBareKeyLine is a key line with no comment of the longest length that a key line may have. Its RSA modulus,
// 2^5912-1, is no product of 2 primes, and a key line is not held to that.
func longestBareKeyLine(t testing.TB) string {
	t.Helper()
	n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 5912), big.NewInt(1))
	k, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if len(line) != names.MaxKeyLine {
		t.Fatalf("the key line is %d bytes, want %d", len(line), names.MaxKeyLine)
	}
	return line
}

func largestJoin(t testing.TB) Join {
	return Join{AgentKey: longestBareKeyLine(t), InviteID: baseAsk().ID, Tenant: baseAsk().Tenant, TS: canon.MaxSafeInt}
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := canon.Encode(v)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

// The largest legal document of each kind decodes and fits its cap, and the cap is under twice its size, so a hostile
// document costs a reader no more than a legal one.
func TestTheLargestDocumentOfEachKindFitsItsCap(t *testing.T) {
	for _, row := range []struct {
		name   string
		raw    []byte
		cap    int
		decode func([]byte) error
	}{
		{"request", encode(t, largestRequest()), MaxRequest, func(b []byte) error { _, err := DecodeRequest(b); return err }},
		{"ask", encode(t, largestAsk()), MaxAsk, func(b []byte) error { _, err := DecodeAsk(b); return err }},
		{"invite", encode(t, largestInvite(t)), MaxInvite, func(b []byte) error { _, err := DecodeInvite(b); return err }},
		{"join", encode(t, largestJoin(t)), MaxJoin, func(b []byte) error { _, err := DecodeJoin(b); return err }},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Logf("the largest %s is %d bytes, and its cap is %d", row.name, len(row.raw), row.cap)
			if len(row.raw) > row.cap || row.cap >= 2*len(row.raw) {
				t.Errorf("the largest document is %d bytes, and its cap is %d, which must be at least that and under twice that", len(row.raw), row.cap)
			}
			if err := row.decode(row.raw); err != nil {
				t.Errorf("decode of the largest legal document: %v", err)
			}
		})
	}
}

type refusalRow[T any] struct {
	name string
	edit func(*T)
	raw  func([]byte) []byte
	want error
	// secret is text that the refusal must not repeat, because the document held it as a secret.
	secret string
}

func refusals[T any](t *testing.T, base T, decode func([]byte) error, rows []refusalRow[T]) {
	t.Helper()
	if err := decode(encode(t, base)); err != nil {
		t.Fatalf("the base document is refused: %v", err)
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			d := base
			if row.edit != nil {
				row.edit(&d)
			}
			raw := encode(t, d)
			if row.raw != nil {
				raw = row.raw(raw)
			}
			err := decode(raw)
			if !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
			if err != nil && row.secret != "" && strings.Contains(err.Error(), row.secret) {
				t.Errorf("the refusal repeats the secret: %v", err)
			}
		})
	}
}

func unknownKey(raw []byte) []byte { return append(raw[:len(raw)-1], `,"zz":"x"}`...) }

func pad(to int) func([]byte) []byte {
	return func(raw []byte) []byte { return append(raw, strings.Repeat(" ", to-len(raw))...) }
}

func TestDecodeAskRefusesAFieldThatBreaksItsGrammar(t *testing.T) {
	refusals(t, baseAsk(), func(b []byte) error { _, err := DecodeAsk(b); return err }, []refusalRow[Ask]{
		{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
		{name: "1 byte over the cap", raw: pad(MaxAsk + 1), want: bundle.ErrLimit},
		{name: "a tenant in upper case", edit: func(a *Ask) { a.Tenant = strings.ToUpper(a.Tenant) }, want: bundle.ErrName},
		{name: "an agent that is no account name", edit: func(a *Ask) { a.Agent = "A" }, want: bundle.ErrName},
		{name: "an agent named owner, which no policy holds", edit: func(a *Ask) { a.Agent = "owner" }, want: bundle.ErrName},
		{name: "an id of 31 digits", edit: func(a *Ask) { a.ID = a.ID[1:] }, want: bundle.ErrInvalid},
		{name: "a host that is no host name", edit: func(a *Ask) { a.Host = "a/b" }, want: bundle.ErrName},
		{name: "a host in upper case", edit: func(a *Ask) { a.Host = "S2" }, want: bundle.ErrName},
		{name: "an account that is no account name", edit: func(a *Ask) { a.Account = "a.b" }, want: bundle.ErrName},
		{name: "a ttl of 59 seconds", edit: func(a *Ask) { a.TTL = policydoc.MinTTL - 1 }, want: bundle.ErrInvalid},
		{name: "a ttl of a second over a day", edit: func(a *Ask) { a.TTL = policydoc.MaxTTL + 1 }, want: bundle.ErrInvalid},
		{name: "a command with a newline", edit: func(a *Ask) { a.Command = "a\nb" }, want: bundle.ErrName},
		{name: "a command of 201 bytes", edit: func(a *Ask) { a.Command = strings.Repeat("a", 201) }, want: bundle.ErrName},
	})
}

func TestDecodeRequestRefusesAReasonOrATokenOutsideItsGrammarAndRunsTheAsksRules(t *testing.T) {
	refusals(t, baseRequest(), func(b []byte) error { _, err := DecodeRequest(b); return err }, []refusalRow[Request]{
		{name: "1 byte over the cap", raw: pad(MaxRequest + 1), want: bundle.ErrLimit},
		{name: "an empty reason", edit: func(r *Request) { r.Reason = "" }, want: bundle.ErrInvalid},
		{name: "a reason of 501 bytes", edit: func(r *Request) { r.Reason = strings.Repeat("a", maxReason+1) }, want: bundle.ErrInvalid},
		{name: "a reason with a newline", edit: func(r *Request) { r.Reason = "a\nb" }, want: bundle.ErrInvalid},
		{name: "an account that is no account name", edit: func(r *Request) { r.Account = "a.b" }, want: bundle.ErrName},
		{name: "a ci_token outside its grammar, which the refusal does not repeat", edit: func(r *Request) { r.CIToken = "s3cr3t/value" }, want: bundle.ErrInvalid, secret: "s3cr3t"},
	})
}

func ecdsaLine(t testing.TB) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return keyLine(s, "")
}

func TestDecodeInviteRefusesAFieldThatBreaksItsGrammar(t *testing.T) {
	refusals(t, baseInvite(t), func(b []byte) error { _, err := DecodeInvite(b); return err }, []refusalRow[Invite]{
		{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
		{name: "1 byte over the cap", raw: pad(MaxInvite + 1), want: bundle.ErrLimit},
		{name: "a tenant in upper case", edit: func(i *Invite) { i.Tenant = strings.ToUpper(i.Tenant) }, want: bundle.ErrName},
		{name: "an invite_id of 31 digits", edit: func(i *Invite) { i.InviteID = i.InviteID[1:] }, want: bundle.ErrInvalid},
		{name: "an agent that is no account name", edit: func(i *Invite) { i.Agent = "A" }, want: bundle.ErrName},
		{name: "an agent named owner-login, which no policy holds", edit: func(i *Invite) { i.Agent = "owner-login" }, want: bundle.ErrName},
		{name: "an expires equal to ts", edit: func(i *Invite) { i.Expires = i.TS }, want: bundle.ErrInvalid},
		{name: "an expires 1 second past the longest life", edit: func(i *Invite) { i.Expires = i.TS + MaxInviteLife + 1 }, want: bundle.ErrInvalid},
		{name: "an expires at the longest life", edit: func(i *Invite) { i.Expires = i.TS + MaxInviteLife }},
		{name: "an invite_key that is no key", edit: func(i *Invite) { i.InviteKey = "ssh-ed25519 AAAA" }, want: bundle.ErrKey},
		{name: "an invite_key that is not ed25519", edit: func(i *Invite) { i.InviteKey = ecdsaLine(t) }, want: bundle.ErrKey},
	})
}

func TestDecodeJoinRefusesAFieldThatBreaksItsGrammarAndTakesAnyKeyType(t *testing.T) {
	refusals(t, baseJoin(t), func(b []byte) error { _, err := DecodeJoin(b); return err }, []refusalRow[Join]{
		{name: "1 byte over the cap", raw: pad(MaxJoin + 1), want: bundle.ErrLimit},
		{name: "an invite_id of 31 digits", edit: func(j *Join) { j.InviteID = j.InviteID[1:] }, want: bundle.ErrInvalid},
		{name: "an agent_key that is no key", edit: func(j *Join) { j.AgentKey = "ssh-ed25519 AAAA" }, want: bundle.ErrKey},
		{name: "an agent_key that is not ed25519", edit: func(j *Join) { j.AgentKey = ecdsaLine(t) }},
		{name: "an agent_key with a comment", edit: func(j *Join) { j.AgentKey = keyLine(agentSigner(t), "laptop") }, want: bundle.ErrKey},
	})
}

func TestCheckWindowRefusesATsBeyondEitherBoundOfTheClock(t *testing.T) {
	const at = 1_700_000_000
	for _, row := range []struct {
		name string
		ts   uint64
		now  int64
		want error
	}{
		{"a ts 300 seconds behind", at - 300, at, nil},
		{"a ts 301 seconds behind", at - 301, at, ErrWindow},
		{"a ts 30 seconds ahead", at + 30, at, nil},
		{"a ts 31 seconds ahead", at + 31, at, ErrWindow},
		{"a ts of 0 against a clock 30 seconds before 1970", 0, -30, nil},
		{"a ts of 0 against a clock 31 seconds before 1970", 0, -31, ErrWindow},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckWindow(row.ts, time.Unix(row.now, 0)); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func TestCheckStoredWindowRefusesARequestOver15MinutesOld(t *testing.T) {
	const at = 1_700_000_000
	for _, row := range []struct {
		name string
		ts   uint64
		want error
	}{
		{"a ts 900 seconds behind", at - 900, nil},
		{"a ts 901 seconds behind", at - 901, ErrWindow},
		{"a ts 301 seconds behind, which the coordinator's window refuses", at - 301, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			if err := CheckStoredWindow(row.ts, time.Unix(at, 0)); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}
