package readauth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// validate is what [Parse] and [Make] share, so a token that is made is a token that parses.
func (c *Claims) validate() error {
	if err := validateCommon(c.Aud, c.Key, c.Exp, c.Iat); err != nil {
		return err
	}
	if !validProcedure(c.Proc) {
		return fmt.Errorf("%w: proc is not a Connect procedure name", ErrMalformed)
	}
	return nil
}

func (c *CallClaims) validate() error {
	read := Claims{Aud: c.Aud, Exp: c.Exp, Iat: c.Iat, Key: c.Key, Proc: c.Proc}
	if err := read.validate(); err != nil {
		return err
	}
	if !names.ValidPreviousHash(c.Body) {
		return fmt.Errorf("%w: body is not sha256: and 64 lower-case hex digits", ErrMalformed)
	}
	return nil
}

func validateCommon(aud, key string, exp, iat int64) error {
	if err := validAudience(aud); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !names.ValidFingerprint(key) {
		return fmt.Errorf("%w: key is not a SHA256 fingerprint", ErrMalformed)
	}
	return validLifetime(exp, iat)
}

// validLifetime is the lifetime rule that every signed document of this package holds, so that no 2 of them allow
// different lifetimes: exp is greater than iat by 1 to the seconds in [Life]. Otherwise it wraps [ErrMalformed].
func validLifetime(exp, iat int64) error {
	if life := exp - iat; life < 1 || life > int64(Life/time.Second) {
		return fmt.Errorf("%w: lifetime is not 1 to %d seconds", ErrMalformed, int64(Life/time.Second))
	}
	return nil
}

// validAudience accepts "TENANT URL PIN" with a tenant that is a lower-case hyphenated UUID, an https URL and a pin in
// the one spelling of [svc.ParsePin]. It only keeps junk out of what the coordinator logs, and [Token.Check] compares
// the URL.
func validAudience(aud string) error {
	if len(aud) > maxAudience {
		return fmt.Errorf("audience is over %d bytes", maxAudience)
	}
	tenant, service, ok := strings.Cut(aud, " ")
	if !ok {
		return errors.New("want TENANT URL PIN")
	}
	if !ValidTenant(tenant) {
		return errors.New("tenant is not a lower-case UUID")
	}
	return validServiceAudience(service)
}

// validServiceAudience accepts "URL PIN" with an https URL and a pin in the one spelling of [svc.ParsePin].
func validServiceAudience(service string) error {
	url, pin, ok := strings.Cut(service, " ")
	if !ok || strings.Contains(pin, " ") {
		return errors.New("want URL PIN")
	}
	if !strings.HasPrefix(url, "https://") {
		return errors.New("URL is not an https URL")
	}
	_, err := svc.ParsePin(pin)
	return err
}

// ValidTenant reports whether s is a tenant ID, the 1 spelling of a tenant in an audience and in the Tlmaccess-Tenant
// header. The coordinator holds the header to it, so that the 2 cannot accept different spellings.
func ValidTenant(s string) bool { return names.ValidTenant(s) }

func validProcedure(s string) bool {
	rest, ok := strings.CutPrefix(s, "/")
	if !ok || len(s) > maxProcedure {
		return false
	}
	service, method, _ := strings.Cut(rest, "/")
	return strings.Contains(service, ".") && procedureName(service) && procedureName(method)
}

func procedureName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}
