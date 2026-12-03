package readauth

import "errors"

// Contract failures of a read token, a call token, a console sign-in token or a closure document, tested with errors.Is.
// A message quotes attacker text only clipped, so no refusal grows with the input, and it never holds the token or the
// document.
var (
	// ErrMalformed is a header that is not the one spelling of a token: too long, not 2 strict base64 parts, a document
	// that is not canonical JSON of exactly the fields of its kind, a field outside its grammar, or a lifetime outside
	// 1 to [Life] seconds. It wraps the error of the canonical decoder when that refused the document.
	ErrMalformed = errors.New("readauth: malformed token")
	// ErrAudience is a token made for another tenant, coordination service or pin than the caller accepts. It is also
	// what [Audience] answers for a tenant or service it cannot write.
	ErrAudience    = errors.New("readauth: token is for another audience")
	ErrProcedure   = errors.New("readauth: token is for another procedure")
	ErrBody        = errors.New("readauth: call token is for another request")
	ErrExpired     = errors.New("readauth: token has expired")
	ErrNotYetValid = errors.New("readauth: token is issued in the future")
	ErrKey         = errors.New("readauth: key is not the one the token names")
	// ErrHead is a closure that names a head other than the tenant's stored policy head, an anchor other than its stored
	// anchor, or the form that the tenant's state does not have.
	ErrHead = errors.New("readauth: closure names another head or anchor than the stored one")
)
