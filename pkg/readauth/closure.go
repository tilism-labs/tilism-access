package readauth

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// ClosureNamespace is the SSHSIG namespace of an account closure document. Nothing else is signed in it, so no policy,
// token or sign-up signature can be presented as a closure.
const ClosureNamespace = "tlmaccess-closure"

const (
	maxClosureDoc    = 2 << 10
	maxClosureAnchor = bundle.MaxAdminKeys
)

// closureLimits are the caps for a revocation record, with the closure's own 2,048 bytes. The decoder checks the size
// before it reads a byte.
var closureLimits = canon.Limits{MaxBytes: maxClosureDoc, MaxDepth: 6, MaxKey: 64, MaxString: bundle.MaxString, MaxEntries: 1000, MaxValues: 20_000, MaxHeld: 4 << 20}

// ClosureClaims is the closure object, in the order RFC 8785 writes the names. It holds exactly 1 of 2 forms: the head
// form, Head and Version, for a tenant with a policy head, and the anchor form, Anchor, for a tenant with none.
type ClosureClaims struct {
	Anchor []string `bundle:"anchor,omitempty"`
	Aud    string   `bundle:"aud"`
	// Exp and Iat are Unix seconds. Exp - Iat is from 1 to the seconds in [Life].
	Exp     int64  `bundle:"exp"`
	Head    string `bundle:"head,omitempty"`
	Iat     int64  `bundle:"iat"`
	Version uint64 `bundle:"version,omitempty"`
}

// Named is what a closure names: the Hash and version of the tenant's stored policy head, or, for a tenant with no head, its
// anchor's admin key fingerprints ([NamedAnchor]). Exactly 1 of the 2 is set, and [Closure.Check] matches no closure to an
// anchor, because a tenant that has no head can't close.
type Named struct {
	Head    string
	Version uint64
	Anchor  []string
}

// NamedAnchor is the [Named] of an anchor that has no head: the SHA256 fingerprint of each of a.Keys, in their order. No
// device makes that form, which a closure check always refuses, so it serves refusal cases and tests.
func NamedAnchor(a policydoc.Anchor) (Named, error) {
	keys, err := keyLines("anchor", a.Keys, maxClosureAnchor)
	if err != nil {
		return Named{}, err
	}
	prints := make([]string, len(keys))
	for i, k := range keys {
		prints[i] = ssh.FingerprintSHA256(k)
	}
	return Named{Anchor: prints}, nil
}

// ClosurePayload returns the bytes that the owner's admin keys sign in [ClosureNamespace] to close the account, for the
// audience aud, issued at now and valid for [Life]. It refuses a zero now and a closure that [ParseClosure] would refuse,
// and wraps [ErrMalformed] for each. A device passes only a head, because [Closure.Check] refuses every closure of the
// anchor form.
func ClosurePayload(aud string, named Named, now time.Time) ([]byte, error) {
	iat, exp, err := times(now)
	if err != nil {
		return nil, err
	}
	c := ClosureClaims{Anchor: named.Anchor, Aud: aud, Exp: exp, Head: named.Head, Iat: iat, Version: named.Version}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return encode(&c)
}

// Closure is a parsed closure document. Nothing in it is trusted until the coordinator has checked it.
type Closure struct {
	claims ClosureClaims
}

// ParseClosure refuses a document over 2,048 bytes before it is read, and one that is not canonical JSON of the closure
// object in exactly 1 of its 2 forms, with a lifetime of 1 to [Life] seconds. Every refusal wraps [ErrMalformed]. It
// checks no signature, no time, no audience and no head.
func ParseClosure(doc []byte) (*Closure, error) {
	c := &Closure{}
	if _, err := canon.Decode(doc, closureLimits, &c.claims); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := c.claims.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Claims returns what the closure says, with its own copy of the anchor. None of it is trusted until [Closure.Check] has
// accepted it and the signatures have verified.
func (c *Closure) Claims() ClosureClaims {
	claims := c.claims
	claims.Anchor = slices.Clone(c.claims.Anchor)
	return claims
}

// Tenant is the TENANT of the audience, which a coordinator looks up for a repeat of an applied closure, because that
// repeat carries no token. It is not trusted until [Closure.Check] has accepted it.
func (c *Closure) Tenant() string {
	tenant, _, _ := strings.Cut(c.claims.Aud, " ")
	return tenant
}

// Check requires the audience to equal, byte for byte, what [Audience] writes for tenant and 1 of services
// ([ErrAudience]), the time to hold by now ([ErrExpired], [ErrNotYetValid]), and the closure to name stored, the tenant's
// stored head ([ErrHead]). A closure of the anchor form is always [ErrHead], because a tenant that has no head can't
// close. Signatures are checked after it.
func (c *Closure) Check(tenant string, services []*svc.Service, stored Named, now time.Time) error {
	e := Expect{Tenant: tenant, Services: services, Now: now}
	if !e.audience(c.claims.Aud) {
		return fmt.Errorf("%w", ErrAudience)
	}
	if err := e.when(c.claims.Exp, c.claims.Iat); err != nil {
		return err
	}
	if !c.claims.names(stored) {
		return fmt.Errorf("%w", ErrHead)
	}
	return nil
}

// names compares Hash and version, so a closure of the anchor form names nothing, and a stored state with no head, or
// with an anchor besides, is named by no closure.
func (c *ClosureClaims) names(stored Named) bool {
	return stored.Head != "" && len(stored.Anchor) == 0 && c.Head == stored.Head && c.Version == stored.Version
}

// validate is what [ParseClosure] and [ClosurePayload] share, so a closure that is made is one that parses.
func (c *ClosureClaims) validate() error {
	if err := validAudience(c.Aud); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := validLifetime(c.Exp, c.Iat); err != nil {
		return err
	}
	headForm, anchorForm := c.Head != "" || c.Version != 0, len(c.Anchor) > 0
	switch {
	case headForm == anchorForm:
		return fmt.Errorf("%w: a closure holds either head and version or anchor", ErrMalformed)
	case headForm:
		return c.validateHead()
	default:
		return c.validateAnchor()
	}
}

// validateHead holds the head form: a Hash and a version of at least 1. The canonical decoder and encoder hold the
// version to 2^53-1.
func (c *ClosureClaims) validateHead() error {
	if !names.ValidPreviousHash(c.Head) {
		return fmt.Errorf("%w: head is not sha256: and 64 lower-case hex digits", ErrMalformed)
	}
	if c.Version < 1 {
		return fmt.Errorf("%w: a head form names its version", ErrMalformed)
	}
	return nil
}

// validateAnchor holds the anchor form: 1 to 16 SHA256 fingerprints. The refusal names an index, never a fingerprint.
func (c *ClosureClaims) validateAnchor() error {
	if len(c.Anchor) > maxClosureAnchor {
		return fmt.Errorf("%w: %d anchor fingerprints, want 1 to %d", ErrMalformed, len(c.Anchor), maxClosureAnchor)
	}
	for i, fp := range c.Anchor {
		if !names.ValidFingerprint(fp) {
			return fmt.Errorf("%w: anchor %d is not a SHA256 fingerprint", ErrMalformed, i)
		}
	}
	return nil
}
