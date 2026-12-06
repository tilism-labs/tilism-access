package hostreport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

var (
	hash     = "sha256:" + strings.Repeat("0", 64)
	nonce    = strings.Repeat("0123456789abcdef", 4)
	fp       = "SHA256:" + strings.Repeat("A", 43)
	longHost = strings.Repeat("a", 31) + "." + strings.Repeat("a", 29) + ".aa"
)

func hostSigner(t testing.TB, n byte) ssh.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = n
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(k ssh.PublicKey, comment string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + comment
}

func quotes(n int) string { return strings.Repeat(`"`, n) }

func baseApplied(t testing.TB) AppliedReport {
	return AppliedReport{
		Build: "1.2.3+abc1234", FetcherKey: keyLine(hostSigner(t, 9).PublicKey(), ""), Hash: hash, Host: "s2", Nonce: nonce,
		Records: hash, RecordsCount: 3, TimeMark: 1_700_000_000, TS: 1_700_000_100, Version: 2,
	}
}

func baseLogin() Login {
	return Login{At: 1_700_000_000, CA: fp, KeyID: "agent-m", Serial: 42, User: "deploy"}
}

func basePlain() PlainLogin { return PlainLogin{Count: 2, First: 1, FP: fp, Last: 2, User: "deploy"} }

func baseLogins() LoginReport {
	return LoginReport{Host: "s2", Logins: bundle.NewList(baseLogin()), Seq: 4, PrevNonEmpty: 3, PrevNonEmptyTS: 1_699_999_000, TS: 1_700_000_100}
}

func baseClaims() ClaimReport {
	return ClaimReport{Claims: bundle.NewList(baseLogin()), Host: "s2", TS: 1_700_000_100}
}

func repeat[T any](x T, n int) bundle.List[T] {
	s := make([]T, n)
	for i := range s {
		s[i] = x
	}
	return bundle.NewList(s...)
}

func largestLogin() Login {
	return Login{At: canon.MaxSafeInt, CA: fp, CertFP: fp, From: quotes(maxFrom), KeyID: quotes(maxKeyID), Port: maxPort, Serial: 1<<64 - 1, User: strings.Repeat("a", 32)}
}

func largestPlain() PlainLogin {
	return PlainLogin{Count: canon.MaxSafeInt, First: canon.MaxSafeInt, FP: fp, Last: canon.MaxSafeInt, User: strings.Repeat("a", 32)}
}

func largestApplied(t testing.TB) AppliedReport {
	r := baseApplied(t)
	r.FetcherKey = keyLine(hostSigner(t, 9).PublicKey(), " "+strings.Repeat(`\`, (2*MaxRejectedText-len(r.FetcherKey)-1)/2))
	r.Build, r.Host = quotes(MaxBuild), longHost
	r.RecordsCount, r.TimeMark, r.TS, r.Version = canon.MaxSafeInt, canon.MaxSafeInt, canon.MaxSafeInt, canon.MaxSafeInt
	r.Caps = bundle.NewList(append(slices.Repeat([]string{quotes(maxTag)}, 15), CapServerAccounts)...)
	r.Refused = repeat(Refusal{Kind: quotes(maxTag), Subject: quotes(maxSubject), Text: quotes(MaxRefusedText)}, MaxRefusals)
	r.RefusedPlain = repeat(largestPlain(), 16)
	r.Rejected = Rejection{Hash: hash, Text: quotes(MaxRejectedText), Version: canon.MaxSafeInt}
	r.RoutineAccounts = repeat(strings.Repeat("a", 32), 64)
	r.ServerAccounts = largestServerAccounts()
	r.Expired, r.RolledBack, r.RoutineDropped, r.ServerAccountsCut, r.Unconfirmed = true, true, true, true, true
	r.SetCAKeys(CAKeys{Custody: CustodyTPM, Pub: p256Key(t), RelayPub: hostSigner(t, 10).PublicKey()})
	return r
}

func p256Key(t testing.TB) ssh.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func largestServerAccounts() bundle.List[string] {
	accounts := make([]string, 64)
	for i := range accounts {
		accounts[i] = fmt.Sprintf("a%031d", i)
	}
	return bundle.NewList(accounts...)
}

// largestAppliedWithLoginSeq is the largest applied report that has a login_seq, which needs the cap login-proof. That cap
// is shorter than the longest cap it replaces, so the report is shorter than [largestApplied] by 24 bytes, and the largest
// legal applied report has no login_seq.
func largestAppliedWithLoginSeq(t testing.TB) AppliedReport {
	r := largestApplied(t)
	caps := slices.Repeat([]string{quotes(maxTag)}, 14)
	r.Caps = bundle.NewList(append(caps, CapServerAccounts, CapLoginProof)...)
	r.LoginSeq = canon.MaxSafeInt
	return r
}

func largestLogins(t testing.TB) LoginReport {
	pairs := make([]bundle.Entry[bundle.List[string]], MaxBatch)
	for i := range pairs {
		pairs[i] = bundle.Entry[bundle.List[string]]{Name: fmt.Sprintf("a%031d", i), Value: bundle.NewList(fp)}
	}
	static, err := bundle.NewEntries(pairs...)
	if err != nil {
		t.Fatal(err)
	}
	return LoginReport{
		Host: longHost, Logins: repeat(largestLogin(), MaxBatch), Lost: canon.MaxSafeInt, LostCert: canon.MaxSafeInt, PlainLogins: repeat(largestPlain(), MaxBatch),
		PrevNonEmpty: canon.MaxSafeInt - 1, PrevNonEmptyTS: canon.MaxSafeInt, Seq: canon.MaxSafeInt, StaticKeys: static, TS: canon.MaxSafeInt,
	}
}

func largestClaims() ClaimReport {
	return ClaimReport{Claims: repeat(largestLogin(), MaxBatch), Dropped: canon.MaxSafeInt, Host: longHost, TS: canon.MaxSafeInt}
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	raw, err := canon.Encode(v)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return raw
}

func TestTheLargestReportOfEachKindFitsItsCap(t *testing.T) {
	for _, row := range []struct {
		name   string
		raw    []byte
		cap    int
		decode func([]byte) error
		size   int
	}{
		{"applied", encode(t, largestApplied(t)), MaxAppliedReport, func(b []byte) error { _, err := DecodeApplied(b); return err }, 19_447},
		{"applied with login_seq", encode(t, largestAppliedWithLoginSeq(t)), MaxAppliedReport, func(b []byte) error { _, err := DecodeApplied(b); return err }, 19_423},
		{"logins", encode(t, largestLogins(t)), MaxLoginReport, func(b []byte) error { _, err := DecodeLogins(b); return err }, 452_286},
		{"claims", encode(t, largestClaims()), MaxClaimReport, func(b []byte) error { _, err := DecodeClaims(b); return err }, 0},
		{"key document", encode(t, largestKeyDoc(t)), MaxKeyDoc, func(b []byte) error { _, err := DecodeKeyDoc(b); return err }, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Logf("the largest %s report is %d bytes, and its cap is %d", row.name, len(row.raw), row.cap)
			if row.size != 0 && len(row.raw) != row.size {
				t.Errorf("the largest report is %d bytes, and hostreport.md says %d", len(row.raw), row.size)
			}
			if len(row.raw) > row.cap || row.cap >= 2*len(row.raw) {
				t.Errorf("the largest report is %d bytes, and its cap is %d, which must be at least that and under twice that", len(row.raw), row.cap)
			}
			if err := row.decode(row.raw); err != nil {
				t.Errorf("decode of the largest legal report: %v", err)
			}
		})
	}
}

func TestALossWithNoLoginsIsALegalReport(t *testing.T) {
	r := LoginReport{Host: "s2", Lost: 3, PrevNonEmpty: 3, PrevNonEmptyTS: 1_699_999_000, Seq: 4, TS: 1_700_000_100}
	got, err := DecodeLogins(encode(t, r))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Lost != 3 || got.Logins.Len() != 0 {
		t.Errorf("got lost %d and %d logins, want 3 and 0", got.Lost, got.Logins.Len())
	}
}

type refusalRow[T any] struct {
	name string
	edit func(*T)
	raw  func([]byte) []byte
	want error
}

func refusals[T any](t *testing.T, base T, decode func([]byte) error, rows []refusalRow[T]) {
	t.Helper()
	if err := decode(encode(t, base)); err != nil {
		t.Fatalf("the base report is refused: %v", err)
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := base
			if row.edit != nil {
				row.edit(&r)
			}
			raw := encode(t, r)
			if row.raw != nil {
				raw = row.raw(raw)
			}
			if err := decode(raw); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}

func unknownKey(raw []byte) []byte { return append(raw[:len(raw)-1], `,"zz":"x"}`...) }

func withoutHost(raw []byte) []byte { return bytes.Replace(raw, []byte(`"host":"s2",`), nil, 1) }

func spaced(raw []byte) []byte { return bytes.Replace(raw, []byte(`{"`), []byte(`{ "`), 1) }

func lostOfZero(raw []byte) []byte {
	return bytes.Replace(raw, []byte(`"prev_nonempty":`), []byte(`"lost":0,"prev_nonempty":`), 1)
}

func pad(to int) func([]byte) []byte {
	return func(raw []byte) []byte { return append(raw, strings.Repeat(" ", to-len(raw))...) }
}

func TestDecodeRefusesAReportThatBreaksARule(t *testing.T) {
	t.Run("applied", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ec, err := ssh.NewPublicKey(&ecKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		withCA := func(edit func(*AppliedReport)) func(*AppliedReport) {
			return func(r *AppliedReport) {
				r.SetCAKeys(CAKeys{Custody: CustodyTPM, Pub: ec, RelayPub: hostSigner(t, 10).PublicKey()})
				edit(r)
			}
		}
		refusals(t, baseApplied(t), func(b []byte) error { _, err := DecodeApplied(b); return err }, []refusalRow[AppliedReport]{
			{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
			{name: "a missing host", raw: withoutHost, want: canon.ErrMissingField},
			{name: "bytes that are not canonical", raw: spaced, want: canon.ErrNotCanonical},
			{name: "1 byte over the cap", raw: pad(MaxAppliedReport + 1), want: bundle.ErrLimit},
			{name: "a host that is no host name", edit: func(r *AppliedReport) { r.Host = "a/b" }, want: bundle.ErrName},
			{name: "a build with a newline", edit: func(r *AppliedReport) { r.Build = "a\nb" }, want: bundle.ErrInvalid},
			{name: "a nonce of 63 digits", edit: func(r *AppliedReport) { r.Nonce = nonce[1:] }, want: bundle.ErrInvalid},
			{name: "a hash without a version", edit: func(r *AppliedReport) { r.Version = 0 }, want: bundle.ErrInvalid},
			{name: "a version without a hash", edit: func(r *AppliedReport) { r.Hash = "" }, want: bundle.ErrInvalid},
			{name: "a login_seq without the login-proof cap", edit: func(r *AppliedReport) {
				r.LoginSeq, r.Caps = 1, bundle.NewList("routine-accounts")
			}, want: bundle.ErrInvalid},
			{name: "a hash without its prefix", edit: func(r *AppliedReport) { r.Hash = r.Nonce }, want: bundle.ErrInvalid},
			{name: "records in upper case", edit: func(r *AppliedReport) { r.Records = strings.ToUpper(hash) }, want: bundle.ErrInvalid},
			{name: "a fetcher key that is no key", edit: func(r *AppliedReport) { r.FetcherKey = "ssh-ed25519 AAAA" }, want: bundle.ErrKey},
			{name: "a fetcher key that is not ed25519", edit: func(r *AppliedReport) { r.FetcherKey = keyLine(ec, "") }, want: bundle.ErrKey},
			{name: "a ca_pub without ca_custody and ca_relay_pub", edit: withCA(func(r *AppliedReport) { r.CACustody, r.CARelayPub = "", "" }), want: bundle.ErrInvalid},
			{name: "a ca_custody of another value", edit: withCA(func(r *AppliedReport) { r.CACustody = "hsm" }), want: bundle.ErrInvalid},
			{name: "a file custody with a P-256 ca_pub", edit: withCA(func(r *AppliedReport) { r.CACustody = CustodyFile }), want: bundle.ErrKey},
			{name: "a ca_pub with a comment", edit: withCA(func(r *AppliedReport) { r.CAPub += " ca" }), want: bundle.ErrKey},
			{name: "a ca_relay_pub that is not ed25519", edit: withCA(func(r *AppliedReport) { r.CARelayPub = keyLine(ec, "") }), want: bundle.ErrKey},
			{name: "a file ca_pub that is the ca_relay_pub", edit: withCA(func(r *AppliedReport) { r.CACustody, r.CAPub = CustodyFile, r.CARelayPub }), want: bundle.ErrKey},
			{name: "a ca_relay_pub that is the fetcher_key", edit: withCA(func(r *AppliedReport) { r.CARelayPub = r.FetcherKey }), want: bundle.ErrKey},
			{name: "an empty cap", edit: func(r *AppliedReport) { r.Caps = bundle.NewList("") }, want: bundle.ErrInvalid},
			{name: "17 caps", edit: func(r *AppliedReport) { r.Caps = repeat("a", 17) }, want: bundle.ErrLimit},
			{name: "a routine account with a dot", edit: func(r *AppliedReport) { r.RoutineAccounts = bundle.NewList("a.b") }, want: bundle.ErrName},
			{name: "a server account with a dot", edit: func(r *AppliedReport) {
				r.Caps, r.ServerAccounts = bundle.NewList(CapServerAccounts), bundle.NewList("a.b")
			}, want: bundle.ErrName},
			{name: "server accounts without the server-accounts cap", edit: func(r *AppliedReport) { r.ServerAccounts = bundle.NewList("a") }, want: bundle.ErrInvalid},
			{name: "server accounts out of order", edit: func(r *AppliedReport) {
				r.Caps, r.ServerAccounts = bundle.NewList(CapServerAccounts), bundle.NewList("b", "a")
			}, want: bundle.ErrInvalid},
			{name: "a server account twice", edit: func(r *AppliedReport) {
				r.Caps, r.ServerAccounts = bundle.NewList(CapServerAccounts), bundle.NewList("a", "a")
			}, want: bundle.ErrInvalid},
			{name: "65 server accounts", edit: func(r *AppliedReport) {
				r.Caps, r.ServerAccounts = bundle.NewList(CapServerAccounts), repeat("a", 65)
			}, want: bundle.ErrLimit},
			{name: "server_accounts_cut without the cap", edit: func(r *AppliedReport) { r.ServerAccountsCut = true }, want: bundle.ErrInvalid},
			{name: "a refusal with no text", edit: func(r *AppliedReport) { r.Refused = bundle.NewList(Refusal{Kind: "k"}) }, want: bundle.ErrInvalid},
			{name: "a refusal kind of 33 bytes", edit: func(r *AppliedReport) {
				r.Refused = bundle.NewList(Refusal{Kind: strings.Repeat("a", maxTag+1), Text: "t"})
			}, want: bundle.ErrInvalid},
			{name: "a refusal subject of 65 bytes", edit: func(r *AppliedReport) {
				r.Refused = bundle.NewList(Refusal{Subject: strings.Repeat("a", maxSubject+1), Text: "t"})
			}, want: bundle.ErrInvalid},
			{name: "a refusal text of 301 bytes", edit: func(r *AppliedReport) {
				r.Refused = bundle.NewList(Refusal{Text: strings.Repeat("a", MaxRefusedText+1)})
			}, want: bundle.ErrInvalid},
			{name: "9 refusals", edit: func(r *AppliedReport) { r.Refused = repeat(Refusal{Text: "t"}, 9) }, want: bundle.ErrLimit},
			{name: "a refused plain key with a count of 0", edit: func(r *AppliedReport) {
				p := basePlain()
				p.Count = 0
				r.RefusedPlain = bundle.NewList(p)
			}, want: bundle.ErrInvalid},
			{name: "17 refused plain keys", edit: func(r *AppliedReport) { r.RefusedPlain = repeat(basePlain(), 17) }, want: bundle.ErrLimit},
			{name: "65 routine accounts", edit: func(r *AppliedReport) { r.RoutineAccounts = repeat("a", 65) }, want: bundle.ErrLimit},
			{name: "a rejection text of 801 characters", edit: func(r *AppliedReport) {
				r.Rejected = Rejection{Hash: hash, Text: strings.Repeat("a", MaxRejectedText+1), Version: 1}
			}, want: bundle.ErrInvalid},
			{name: "a rejected document with a bad hash", edit: func(r *AppliedReport) { r.Rejected = Rejection{Hash: "x", Version: 1} }, want: bundle.ErrInvalid},
			{name: "a rejected document of version 0", edit: func(r *AppliedReport) { r.Rejected = Rejection{Hash: hash, Text: "t"} }, want: bundle.ErrInvalid},
		})
	})
	t.Run("logins", func(t *testing.T) {
		login := func(edit func(*Login)) func(*LoginReport) {
			return func(r *LoginReport) {
				l := baseLogin()
				edit(&l)
				r.Logins = bundle.NewList(l)
			}
		}
		static := func(pairs ...bundle.Entry[bundle.List[string]]) func(*LoginReport) {
			return func(r *LoginReport) {
				e, err := bundle.NewEntries(pairs...)
				if err != nil {
					t.Fatal(err)
				}
				r.StaticKeys = e
			}
		}
		many := func(n int) bundle.List[string] { return repeat(fp, n) }
		refusals(t, baseLogins(), func(b []byte) error { _, err := DecodeLogins(b); return err }, []refusalRow[LoginReport]{
			{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
			{name: "a missing host", raw: withoutHost, want: canon.ErrMissingField},
			{name: "bytes that are not canonical", raw: spaced, want: canon.ErrNotCanonical},
			{name: "1 byte over the cap", raw: pad(MaxLoginReport + 1), want: bundle.ErrLimit},
			{name: "a host that is no host name", edit: func(r *LoginReport) { r.Host = "" }, want: bundle.ErrName},
			{name: "a seq of 0", edit: func(r *LoginReport) { r.Seq, r.PrevNonEmpty = 0, 0 }, want: bundle.ErrInvalid},
			{name: "a previous seq that is not below it", edit: func(r *LoginReport) { r.PrevNonEmpty = r.Seq }, want: bundle.ErrInvalid},
			{name: "a previous seq's ts without the previous seq", edit: func(r *LoginReport) { r.PrevNonEmpty = 0 }, want: bundle.ErrInvalid},
			{name: "a previous seq without its ts", edit: func(r *LoginReport) { r.PrevNonEmptyTS = 0 }, want: bundle.ErrInvalid},
			{name: "a lost of 0", raw: lostOfZero, want: canon.ErrNotCanonical},
			{name: "a lost_cert above lost", edit: func(r *LoginReport) { r.Lost, r.LostCert = 3, 4 }, want: bundle.ErrInvalid},
			{name: "501 logins", edit: func(r *LoginReport) { r.Logins = repeat(baseLogin(), 501) }, want: bundle.ErrLimit},
			{name: "a CA that is not a fingerprint", edit: login(func(l *Login) { l.CA = "SHA256:" + strings.Repeat("A", 42) }), want: bundle.ErrInvalid},
			{name: "a certificate key that is not a fingerprint", edit: login(func(l *Login) { l.CertFP = "x" }), want: bundle.ErrInvalid},
			{name: "a user with a dot", edit: login(func(l *Login) { l.User = "a.b" }), want: bundle.ErrName},
			{name: "a key ID of 129 bytes", edit: login(func(l *Login) { l.KeyID = strings.Repeat("a", maxKeyID+1) }), want: bundle.ErrInvalid},
			{name: "a source of 65 bytes", edit: login(func(l *Login) { l.From = strings.Repeat("a", maxFrom+1) }), want: bundle.ErrInvalid},
			{name: "a port of 65536", edit: login(func(l *Login) { l.Port = maxPort + 1 }), want: bundle.ErrInvalid},
			{name: "501 plain logins", edit: func(r *LoginReport) { r.PlainLogins = repeat(basePlain(), MaxBatch+1) }, want: bundle.ErrLimit},
			{name: "a plain login with a fingerprint that is not one", edit: func(r *LoginReport) {
				p := basePlain()
				p.FP = "x"
				r.PlainLogins = bundle.NewList(p)
			}, want: bundle.ErrInvalid},
			{name: "a plain login with a user with a dot", edit: func(r *LoginReport) {
				p := basePlain()
				p.User = "a.b"
				r.PlainLogins = bundle.NewList(p)
			}, want: bundle.ErrName},
			{name: "a plain login seen first after it was last", edit: func(r *LoginReport) {
				p := basePlain()
				p.First = p.Last + 1
				r.PlainLogins = bundle.NewList(p)
			}, want: bundle.ErrInvalid},
			{name: "a static account with a dot", edit: static(bundle.Entry[bundle.List[string]]{Name: "a.b", Value: many(1)}), want: bundle.ErrName},
			{name: "a static fingerprint without its prefix", edit: static(bundle.Entry[bundle.List[string]]{Name: "a", Value: bundle.NewList(fp[7:])}), want: bundle.ErrInvalid},
			{name: "501 static accounts with no fingerprint", edit: func(r *LoginReport) {
				pairs := make([]bundle.Entry[bundle.List[string]], MaxBatch+1)
				for i := range pairs {
					pairs[i] = bundle.Entry[bundle.List[string]]{Name: fmt.Sprintf("a%d", i), Value: bundle.NewList[string]()}
				}
				static(pairs...)(r)
			}, want: bundle.ErrLimit},
			{name: "501 static fingerprints in 2 accounts", edit: static(
				bundle.Entry[bundle.List[string]]{Name: "a", Value: many(251)}, bundle.Entry[bundle.List[string]]{Name: "b", Value: many(250)}), want: bundle.ErrLimit},
		})
	})
	t.Run("claims", func(t *testing.T) {
		refusals(t, baseClaims(), func(b []byte) error { _, err := DecodeClaims(b); return err }, []refusalRow[ClaimReport]{
			{name: "an unknown key", raw: unknownKey, want: canon.ErrUnknownField},
			{name: "a missing host", raw: withoutHost, want: canon.ErrMissingField},
			{name: "bytes that are not canonical", raw: spaced, want: canon.ErrNotCanonical},
			{name: "1 byte over the cap", raw: pad(MaxClaimReport + 1), want: bundle.ErrLimit},
			{name: "a host that is no host name", edit: func(r *ClaimReport) { r.Host = "-o" }, want: bundle.ErrName},
			{name: "501 claims", edit: func(r *ClaimReport) { r.Claims = repeat(baseLogin(), MaxBatch+1) }, want: bundle.ErrLimit},
			{name: "a claim that breaks a rule of a login", edit: func(r *ClaimReport) {
				l := baseLogin()
				l.User = "A"
				r.Claims = bundle.NewList(l)
			}, want: bundle.ErrName},
		})
	})
}
