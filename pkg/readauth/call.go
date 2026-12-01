package readauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// CallNamespace is the SSHSIG namespace of a call token. A read token is never signed in it, so the 2 kinds cannot
	// be taken for each other.
	CallNamespace = "tlmaccess-call"
	CallHeader    = "Tlmaccess-Call"
)

var callLimits = canon.Limits{MaxBytes: maxCallDoc, MaxDepth: 1, MaxKey: 8, MaxString: maxAudience, MaxEntries: 6, MaxValues: 7, MaxHeld: 4 << 10}

// CallClaims is what a call token's key signed. A call token authenticates a procedure that changes state, so it also
// names the one request it is for.
type CallClaims struct {
	Aud string `bundle:"aud"`
	// Body is [BodyHash] of the exact request message bytes.
	Body string `bundle:"body"`
	// Exp and Iat are Unix seconds. Exp - Iat is from 1 to the seconds in [Life].
	Exp int64 `bundle:"exp"`
	Iat int64 `bundle:"iat"`
	// Key is the SHA256 fingerprint of the signing key. It selects which key to verify against and grants nothing.
	Key  string `bundle:"key"`
	Proc string `bundle:"proc"`
}

// BodyHash is the claim that names a request message: "sha256:" and the lower-case hex SHA-256 of body, the exact
// message bytes after decompression and before they are unmarshalled.
func BodyHash(body []byte) string {
	h := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(h[:])
}

// CallPayload writes the document of a call token that key signs for procedure proc, audience aud and request body, and
// returns the exact bytes to sign in [CallNamespace]. It hashes body itself, so a caller cannot sign a hash it did not
// compute. It refuses a nil key, a zero now and a claim that [ParseCall] would refuse, and wraps [ErrMalformed] for
// each.
func CallPayload(key ssh.PublicKey, aud, proc string, body []byte, now time.Time) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: no key", ErrMalformed)
	}
	iat, exp, err := times(now)
	if err != nil {
		return nil, err
	}
	c := CallClaims{Aud: aud, Body: BodyHash(body), Exp: exp, Iat: iat, Key: ssh.FingerprintSHA256(key), Proc: proc}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return encode(&c)
}

// AssembleCall writes the [CallHeader] header's value from payload and sig, and refuses what [ParseCall] or
// [CallToken.Verify] would refuse, so that a signing gate learns at once that a header cannot pass. It is no check that
// payload came from [CallPayload].
func AssembleCall(key ssh.PublicKey, payload, sig []byte) (string, error) {
	return assemble(key, payload, sig, CallNamespace, func(header string) (string, error) {
		t, err := ParseCall(header)
		if err != nil {
			return "", err
		}
		return t.claims.Key, nil
	})
}

// assemble joins payload and sig, reads the result with parse, then holds key to its key claim and the signature to key
// in namespace, with the errors [AssembleCall] gives.
func assemble(key ssh.PublicKey, payload, sig []byte, namespace string, parse func(string) (string, error)) (string, error) {
	token := join(payload, sig)
	named, err := parse(token)
	if err != nil {
		return "", err
	}
	if err := checkKey(key, named); err != nil {
		return "", err
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{key}, namespace, payload, sig); err != nil {
		return "", fmt.Errorf("readauth: signature: %w", err)
	}
	return token, nil
}

// MakeCall signs a call token for procedure proc of audience aud and request body, issued at now, and returns the
// [CallHeader] header's value. It is [CallPayload] and a signature of it in [CallNamespace], joined as [AssembleCall]
// joins them.
func MakeCall(s ssh.Signer, aud, proc string, body []byte, now time.Time) (string, error) {
	payload, err := CallPayload(s.PublicKey(), aud, proc, body, now)
	if err != nil {
		return "", err
	}
	return signDoc(s, CallNamespace, payload)
}

// CallToken is a parsed, unverified call token. Nothing in it is trusted until [CallToken.Check], [CallToken.Verify]
// and [CallToken.CheckBody] have run.
type CallToken struct {
	signed
	claims CallClaims
}

// ParseCall reads the value of the [CallHeader] header with the rules of [Parse], for a document of at most 640 bytes
// with the 6 claims of [CallClaims]. It checks no signature, no time and no body.
func ParseCall(header string) (*CallToken, error) {
	t := &CallToken{}
	s, err := parseDoc(header, maxCallDoc, callLimits, &t.claims)
	if err != nil {
		return nil, err
	}
	t.signed = s
	return t, nil
}

// Claims returns what the token says. None of it is verified until [CallToken.Verify] has accepted the token.
func (t *CallToken) Claims() CallClaims { return t.claims }

// Check holds the claims to this call as [Token.Check] does: the audience ([ErrAudience]), the procedure
// ([ErrProcedure]), then the time. It checks no signature and no body. The body is [CallToken.CheckBody]'s, after
// the signature, so that no caller without a valid signature can make the server read a request body.
func (t *CallToken) Check(e Expect) error {
	if err := e.where(t.claims.Aud, t.claims.Proc); err != nil {
		return err
	}
	return e.when(t.claims.Exp, t.claims.Iat)
}

// CheckBody refuses, with [ErrBody], a request whose [BodyHash] is not the token's body claim, and otherwise returns the
// token's spend ID. The caller runs it after [CallToken.Verify] or a cached acceptance and before the handler: a spend
// before the signature is accepted would let anyone burn a victim's next call with a junk signature. The spend ID is
// predictable, so it never decides acceptance.
func (t *CallToken) CheckBody(body []byte, key ssh.PublicKey) (spendID string, err error) {
	if BodyHash(body) != t.claims.Body {
		return "", fmt.Errorf("%w", ErrBody)
	}
	return sshsig.SignedID(key, CallNamespace, t.doc), nil
}

// Verify asks v to check the token's signature in [CallNamespace], for exactly key and no other. The caller runs
// [CallToken.Check] first and [CallToken.CheckBody] after.
func (t *CallToken) Verify(ctx context.Context, v Verifier, key ssh.PublicKey) (sshsig.Verified, error) {
	return t.verify(ctx, v, CallNamespace, t.claims.Key, key)
}
