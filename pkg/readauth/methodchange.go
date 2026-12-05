package readauth

import (
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// SignInMethodNamespace is the SSHSIG namespace of a sign-in method change document. Nothing else is signed in it, so
// no token or policy signature can be presented as a method change.
const SignInMethodNamespace = "tlmaccess-signin-method"

// MaxMethodChange is the cap of a method change document in bytes, held before its signature is checked and before
// [ParseMethodChange] reads any field. The largest legal document is 1,826 bytes.
const MaxMethodChange = 2 << 10

const (
	OpAdd              = "add"
	OpRemove           = "remove"
	OpDisableProviders = "disable-providers"
	OpEnableProviders  = "enable-providers"
)

// canon.Decode checks MaxBytes before it reads a byte, so it is the size check of [ParseMethodChange].
var methodChangeLimits = canon.Limits{MaxBytes: MaxMethodChange, MaxDepth: 6, MaxKey: 64, MaxString: bundle.MaxString, MaxEntries: 1000, MaxValues: 20_000, MaxHeld: 4 << 20}

// MethodChange is a sign-in method change document. An empty optional field is absent from the document, and which of
// them a document holds depends on Op and Provider.
type MethodChange struct {
	Aud        string `bundle:"aud"`
	Change     string `bundle:"change"`
	Credential string `bundle:"credential,omitempty"`
	Email      string `bundle:"email,omitempty"`
	Exp        int64  `bundle:"exp"`
	Iat        int64  `bundle:"iat"`
	KeyHash    string `bundle:"key_hash,omitempty"`
	// Login is GitHub's login for the identity, for display only.
	Login    string `bundle:"login,omitempty"`
	Op       string `bundle:"op"`
	Provider string `bundle:"provider,omitempty"`
	Subject  string `bundle:"subject,omitempty"`
}

// ParseMethodChange refuses b over [MaxMethodChange] bytes before any field is read, and anything but canonical JSON of
// a method change object whose fields are the set its op and provider give, with a lifetime of 1 to [Life] seconds.
// Every refusal wraps [ErrMalformed] and names a field, never its value. It checks no signature, audience, time or
// record.
func ParseMethodChange(b []byte) (MethodChange, error) {
	var c MethodChange
	if _, err := canon.Decode(b, methodChangeLimits, &c); err != nil {
		return MethodChange{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := c.validate(); err != nil {
		return MethodChange{}, err
	}
	return c, nil
}

// Encode writes c as its canonical document, the bytes that an admin key signs in [SignInMethodNamespace]. It refuses
// what [ParseMethodChange] would refuse and never drops a field to make c pass, so an email outside its grammar is
// refused here.
func (c MethodChange) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	return encode(&c)
}

// validate is what [ParseMethodChange] and [MethodChange.Encode] share, so a document that is made is one that parses.
func (c MethodChange) validate() error {
	if err := validAudience(c.Aud); err != nil {
		return fmt.Errorf("%w: aud: %w", ErrMalformed, err)
	}
	if !names.ValidHex16(c.Change) {
		return fmt.Errorf("%w: change is not 32 lower-case hex digits", ErrMalformed)
	}
	if err := validLifetime(c.Exp, c.Iat); err != nil {
		return err
	}
	switch c.Op {
	case OpAdd, OpRemove:
		return c.validMethod()
	case OpDisableProviders, OpEnableProviders:
		return c.validToggle()
	}
	return fmt.Errorf("%w: op is not %s, %s, %s or %s", ErrMalformed, OpAdd, OpRemove, OpDisableProviders, OpEnableProviders)
}

func (c MethodChange) validToggle() error {
	if c != (MethodChange{Aud: c.Aud, Change: c.Change, Exp: c.Exp, Iat: c.Iat, Op: c.Op}) {
		return fmt.Errorf("%w: a toggle of the provider methods holds only aud, change, exp, iat and op", ErrMalformed)
	}
	return nil
}

func (c MethodChange) validMethod() error {
	if !names.ValidMethod(c.Provider) {
		return fmt.Errorf("%w: provider is not %s, %s, %s or %s", ErrMalformed, names.MethodApple, names.MethodGitHub, names.MethodGoogle, names.MethodPasskey)
	}
	if c.Provider == names.MethodPasskey {
		return c.validPasskey()
	}
	return c.validIdentity()
}

func (c MethodChange) validPasskey() error {
	switch {
	case c.Subject != "" || c.Email != "" || c.Login != "":
		return fmt.Errorf("%w: a passkey holds no subject, email or login", ErrMalformed)
	case !names.ValidCredentialID(c.Credential):
		return fmt.Errorf("%w: credential is not a credential ID", ErrMalformed)
	case !names.ValidPreviousHash(c.KeyHash):
		return fmt.Errorf("%w: key_hash is not sha256: and 64 lower-case hex digits", ErrMalformed)
	}
	return nil
}

func (c MethodChange) validIdentity() error {
	byEmail := names.DisplayOf(c.Provider) == names.DisplayEmail
	switch {
	case c.Credential != "" || c.KeyHash != "":
		return fmt.Errorf("%w: a provider identity holds no credential or key_hash", ErrMalformed)
	case !names.ValidSubject(c.Provider, c.Subject):
		return fmt.Errorf("%w: subject is outside the grammar of its provider", ErrMalformed)
	case c.Email != "" && !byEmail:
		return fmt.Errorf("%w: only %s and %s hold an email", ErrMalformed, names.MethodApple, names.MethodGoogle)
	case c.Email != "" && !ValidEmail(c.Email):
		return fmt.Errorf("%w: email is outside its grammar", ErrMalformed)
	case c.Login != "" && byEmail:
		return fmt.Errorf("%w: only %s holds a login", ErrMalformed, names.MethodGitHub)
	case c.Login != "" && !ValidGitHubLogin(c.Login):
		return fmt.Errorf("%w: login is not a GitHub login", ErrMalformed)
	}
	return nil
}
