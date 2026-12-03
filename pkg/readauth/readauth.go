package readauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// Namespace is the SSHSIG namespace of a read token. Nothing else is signed in it.
	Namespace = "tlmaccess-read"
	Header    = "Tlmaccess-Read"
	// Life is the longest a token lives, and exactly how long [Make] and [MakeCall] make it live.
	Life = 5 * time.Minute
	// Skew is how far ahead of the checker's clock a token may be issued. Nothing is allowed past the expiry.
	Skew = 30 * time.Second

	// maxDoc, maxCallDoc and maxSig cap the parts of a token after decoding, so a hostile caller costs 1 bounded read
	// before anything is hashed. A document's cap is also the canonical decoder's MaxBytes.
	maxDoc       = 512
	maxCallDoc   = 640
	maxSig       = 4 << 10
	maxAudience  = 224
	maxProcedure = 128
)

// limits are the caps on reading a read token's document, which is signed by a key the caller has not yet found.
var limits = canon.Limits{MaxBytes: maxDoc, MaxDepth: 1, MaxKey: 8, MaxString: maxAudience, MaxEntries: 5, MaxValues: 6, MaxHeld: 4 << 10}

// Claims is what a read token's key signed. Its fields are in the order RFC 8785 writes their names, which the decoder
// requires.
type Claims struct {
	Aud string `bundle:"aud"`
	Exp int64  `bundle:"exp"`
	Iat int64  `bundle:"iat"`
	// Key is the SHA256 fingerprint of the signing key. It selects which key to verify against and grants nothing.
	Key  string `bundle:"key"`
	Proc string `bundle:"proc"`
}

// Audience writes the audience of a token for tenant at s: the tenant UUID, the service URL and its pin from s, joined
// by single spaces, so a second normaliser cannot disagree. It wraps [ErrAudience] for a tenant that is not a
// lower-case hyphenated UUID, a zero or nil s, or an audience too long to carry.
func Audience(tenant string, s *svc.Service) (string, error) {
	service, err := serviceAudience(s)
	if err != nil {
		return "", err
	}
	aud := tenant + " " + service
	if err := validAudience(aud); err != nil {
		return "", fmt.Errorf("%w: %w", ErrAudience, err)
	}
	return aud, nil
}

// serviceAudience is "URL PIN" of s, spelled once for both [Audience] and [SignUpAudience]. It wraps [ErrAudience] for a
// nil s or one with no URL or no pin.
func serviceAudience(s *svc.Service) (string, error) {
	if s == nil || s.URL() == "" || s.Pin().IsZero() {
		return "", fmt.Errorf("%w: no coordination service", ErrAudience)
	}
	return s.URL() + " " + s.Pin().String(), nil
}

// Make signs a token for the procedure proc of the audience aud, issued at now and valid for [Life], and returns the
// header's value. It refuses a claim that [Parse] would refuse, so every token it returns parses, and wraps
// [ErrMalformed] for that and for a zero now.
func Make(s ssh.Signer, aud, proc string, now time.Time) (string, error) {
	iat, exp, err := times(now)
	if err != nil {
		return "", err
	}
	c := Claims{Aud: aud, Exp: exp, Iat: iat, Key: ssh.FingerprintSHA256(s.PublicKey()), Proc: proc}
	if err := c.validate(); err != nil {
		return "", err
	}
	doc, err := encode(&c)
	if err != nil {
		return "", err
	}
	return signDoc(s, Namespace, doc)
}

// times is the 1 place that every maker reads its time from, for a token that lives exactly [Life]. A zero now is a
// clock that was never read, which would issue a token in year 1, so it wraps [ErrMalformed].
func times(now time.Time) (iat, exp int64, err error) {
	if now.IsZero() {
		return 0, 0, fmt.Errorf("%w: no issue time", ErrMalformed)
	}
	return now.Unix(), now.Add(Life).Unix(), nil
}

func encode(c any) ([]byte, error) {
	doc, err := canon.Encode(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return doc, nil
}

func signDoc(s ssh.Signer, namespace string, doc []byte) (string, error) {
	sig, err := sshsig.Sign(s, namespace, doc)
	if err != nil {
		return "", fmt.Errorf("readauth: sign: %w", err)
	}
	return join(doc, sig), nil
}

type signed struct {
	doc []byte
	sig []byte
}

// Message returns a copy of the exact bytes the key signed: the canonical document as it arrived.
func (s signed) Message() []byte { return append([]byte(nil), s.doc...) }

// CacheKey is the SHA-256 of the exact header value, the document and the signature together, and a cache of
// acceptances must key on it and on nothing that leaves out the signature. So a junk signature over a cached document
// is verified and refused, and a refusal is never cached.
func (s signed) CacheKey() [sha256.Size]byte { return sha256.Sum256([]byte(join(s.doc, s.sig))) }

// split refuses everything but 2 parts joined by 1 dot, each the unpadded URL-safe base64 of 1 to maxDoc bytes (the
// document) or 1 to maxSig bytes (the signature) with the trailing bits zero. Every refusal wraps [ErrMalformed].
func split(header string, maxDoc int) (signed, error) {
	// A header without a dot leaves b empty, and a second dot lands in b, which base64 refuses, so decode64 is the only
	// check of the shape.
	a, b, _ := strings.Cut(header, ".")
	doc, err := decode64(a, maxDoc)
	if err != nil {
		return signed{}, fmt.Errorf("%w: document: %w", ErrMalformed, err)
	}
	sig, err := decode64(b, maxSig)
	if err != nil {
		return signed{}, fmt.Errorf("%w: signature: %w", ErrMalformed, err)
	}
	return signed{doc: doc, sig: sig}, nil
}

// checkKey refuses a nil key with [sshsig.ErrUntrustedKey], and a key whose fingerprint is not named with [ErrKey].
func checkKey(key ssh.PublicKey, named string) error {
	if key == nil {
		return fmt.Errorf("readauth: no key for %s: %w", named, sshsig.ErrUntrustedKey)
	}
	if ssh.FingerprintSHA256(key) != named {
		return fmt.Errorf("%w", ErrKey)
	}
	return nil
}

// verify asks v to check the signature in namespace for exactly key, which must be the key the token names.
func (s signed) verify(ctx context.Context, v Verifier, namespace, named string, key ssh.PublicKey) (sshsig.Verified, error) {
	if err := checkKey(key, named); err != nil {
		return sshsig.Verified{}, err
	}
	out, err := v.VerifyAll(ctx, []ssh.PublicKey{key}, namespace, s.doc, [][]byte{s.sig}, 1)
	if err != nil {
		return sshsig.Verified{}, fmt.Errorf("readauth: signature: %w", err)
	}
	return out, nil
}

// Token is a parsed, unverified read token. Nothing in it is trusted until [Token.Check] and [Token.Verify] have run.
type Token struct {
	signed
	claims Claims
}

// Parse reads the value of the [Header] header and refuses everything but the one spelling of a read token: canonical
// JSON of the 5 claims, each inside its grammar, with a lifetime of 1 to [Life] seconds. Every refusal wraps
// [ErrMalformed]. It checks no signature and no time.
func Parse(header string) (*Token, error) {
	t := &Token{}
	s, err := parseDoc(header, maxDoc, limits, &t.claims)
	if err != nil {
		return nil, err
	}
	t.signed = s
	return t, nil
}

// parseDoc is what every token parser shares: split, the canonical decode of the document into claims under l, and
// claims' own grammars. Every refusal wraps [ErrMalformed], and a refusal of the decoder wraps its error too.
func parseDoc(header string, maxDoc int, l canon.Limits, claims interface{ validate() error }) (signed, error) {
	s, err := split(header, maxDoc)
	if err != nil {
		return signed{}, err
	}
	if _, err := canon.Decode(s.doc, l, claims); err != nil {
		return signed{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := claims.validate(); err != nil {
		return signed{}, err
	}
	return s, nil
}

// Claims returns what the token says. None of it is verified until [Token.Verify] has accepted the token.
func (t *Token) Claims() Claims { return t.claims }

type Expect struct {
	// Tenant is the tenant the call chose. A Tenant that [Audience] refuses, such as an empty one, refuses every token.
	Tenant string
	// Services are the coordination services this coordinator answers as. A pin rollout lists the old and the new. An
	// empty list refuses every token.
	Services  []*svc.Service
	Procedure string
	Now       time.Time
}

// Check holds the claims to this call in order: the audience ([ErrAudience]), the procedure ([ErrProcedure]), then the
// time ([ErrExpired], or [ErrNotYetValid] for an issue time more than [Skew] ahead). The audience must equal what
// [Audience] writes for e.Tenant and one of e.Services, byte for byte, and is never normalised. It checks no signature.
func (t *Token) Check(e Expect) error {
	if err := e.where(t.claims.Aud, t.claims.Proc); err != nil {
		return err
	}
	return e.when(t.claims.Exp, t.claims.Iat)
}

func (e Expect) where(aud, proc string) error {
	if !e.audience(aud) {
		return fmt.Errorf("%w", ErrAudience)
	}
	if proc != e.Procedure {
		return fmt.Errorf("%w", ErrProcedure)
	}
	return nil
}

func (e Expect) when(exp, iat int64) error {
	now := e.Now.Unix()
	if now >= exp {
		return fmt.Errorf("%w", ErrExpired)
	}
	if iat > now+int64(Skew/time.Second) {
		return fmt.Errorf("%w", ErrNotYetValid)
	}
	return nil
}

// Verifier is the part of [sshsig.OpenSSHVerifier] that [Token.Verify] uses, so a caller can pass its own gate in front
// of ssh-keygen. A Verifier must be the dual verifier or a gate around one: Verify trusts its answer.
type Verifier interface {
	VerifyAll(ctx context.Context, keys []ssh.PublicKey, namespace string, msg []byte, armored [][]byte, need int) (sshsig.Verified, error)
}

var _ Verifier = (*sshsig.OpenSSHVerifier)(nil)

// Verify asks v to check the signature in [Namespace] for exactly key, the key the caller found for [Claims.Key] after
// running [Token.Check]. A nil key wraps [sshsig.ErrUntrustedKey], a key whose fingerprint is not the claimed one wraps
// [ErrKey], and a signature that does not verify wraps v's own errors.
func (t *Token) Verify(ctx context.Context, v Verifier, key ssh.PublicKey) (sshsig.Verified, error) {
	return t.verify(ctx, v, Namespace, t.claims.Key, key)
}

func (e Expect) audience(aud string) bool {
	for _, s := range e.Services {
		if want, err := Audience(e.Tenant, s); err == nil && want == aud {
			return true
		}
	}
	return false
}

func join(doc, sig []byte) string {
	e := base64.RawURLEncoding
	return e.EncodeToString(doc) + "." + e.EncodeToString(sig)
}

// decode64 reads s as unpadded URL-safe base64 in its one spelling. The decoder skips CR and LF and accepts non-zero
// trailing bits, so the bytes are encoded again and compared with s.
func decode64(s string, limit int) ([]byte, error) {
	if s == "" || len(s) > limit*4/3+4 {
		return nil, fmt.Errorf("%d characters is not 1 to %d bytes", len(s), limit)
	}
	e := base64.RawURLEncoding
	b, err := e.DecodeString(s)
	if err != nil || len(b) > limit || e.EncodeToString(b) != s {
		return nil, fmt.Errorf("not unpadded URL-safe base64 of at most %d bytes", limit)
	}
	return b, nil
}
