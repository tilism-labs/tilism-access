// Package hostedca owns the binding that ties a hosted CA's new key to the owner's anchor, tenant and run, written with
// [Encode] and checked with [Check]. Both read bytes through [DecodeBinding], so the writer cannot make what the reader
// refuses.
package hostedca

import (
	"encoding/hex"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// Namespace is the SSHSIG namespace of a binding. Nothing else is signed in it, so no token that the hosted CA signs
	// can be read as a binding.
	Namespace = "tlmaccess-ca-binding"

	// MaxBinding is the most bytes of a binding, the cap of a revocation record. The largest legal binding is 35,645
	// bytes.
	MaxBinding = 64 << 10

	// NonceLen is the length of a run's nonce in bytes, which a binding writes as 2*NonceLen lower-case hexadecimal digits.
	NonceLen = 32

	// Signatures is how many signatures a binding carries: the hosted CA's key and the vendor relay key.
	Signatures = 2
)

// The refusals of this package, each wrapping the detail of what was wrong. The first 6 and [ErrKey] are shared with
// pkg/bundle, so each has 1 value for every package that returns it.
var (
	ErrNotCanonical = canon.ErrNotCanonical
	ErrDuplicateKey = canon.ErrDuplicateKey
	ErrUnknownField = canon.ErrUnknownField
	ErrMissingField = canon.ErrMissingField
	ErrFieldType    = canon.ErrFieldType
	// ErrLimit is a binding over a cap of a revocation record, or with more than 16 admin keys.
	ErrLimit = canon.ErrLimit
	// ErrKey is a key field that is not a key line, or a key that appears twice in the binding, a key and its FIDO twin
	// included.
	ErrKey = names.ErrKey

	ErrName = errors.New("hostedca: bad tenant")
	// ErrInvalid is an admin_threshold outside its range, or a nonce that is not 64 lower-case hexadecimal digits.
	ErrInvalid = errors.New("hostedca: breaks a rule of the format")
	ErrCount   = errors.New("hostedca: a binding carries exactly 2 signatures")
	// ErrUnpinned is a device whose release has no vendor relay key for its coordinator. Check returns it for a nil
	// relay key.
	ErrUnpinned = errors.New("hostedca: no vendor relay key to check a binding under")
	ErrRelayKey = errors.New("hostedca: relay_key is not the vendor relay key")
	ErrTenant   = errors.New("hostedca: binding is for another tenant")
	// ErrAnchor is admin_keys or an admin_threshold that are not the run's anchor.
	ErrAnchor = errors.New("hostedca: binding names another anchor")
	ErrNonce  = errors.New("hostedca: binding answers another run")
)

// bindingLimits are the caps of a revocation record, with the binding's own 65,536 bytes.
var bindingLimits = canon.Limits{MaxBytes: MaxBinding, MaxDepth: 6, MaxKey: 64, MaxString: bundle.MaxString, MaxEntries: 1000, MaxValues: 20_000, MaxHeld: 4 << 20}

var kind = sigdoc.Kind{Package: "hostedca", Namespace: Namespace, MaxBytes: MaxBinding}

// Binding is the binding object, in the order RFC 8785 writes the names. Nothing in it is trusted until [Check] has
// verified both signatures over its bytes.
type Binding struct {
	AdminKeys      canon.List[string] `bundle:"admin_keys,max=16"`
	AdminThreshold uint64             `bundle:"admin_threshold"`
	Nonce          string             `bundle:"nonce"`
	RelayKey       string             `bundle:"relay_key"`
	RoutineCA      string             `bundle:"routine_ca"`
	Tenant         string             `bundle:"tenant"`
}

// Encode returns the canonical bytes of b, after reading them back as [DecodeBinding] does, so that the hosted CA
// cannot sign a binding that a device would refuse.
func Encode(b Binding) ([]byte, error) {
	raw, err := canon.Encode(&b)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeBinding(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// DecodeBinding decodes raw as a binding and holds it to the rules of the format. It reads bytes that nobody has
// checked, so a device calls [Check].
func DecodeBinding(raw []byte) (Binding, error) {
	return canon.DecodeChecked(raw, bindingLimits, Binding.validate)
}

// validate holds the fields to the rules that read the binding alone, in the order: the tenant, the keys, the threshold
// and the nonce.
func (b Binding) validate() error {
	if !names.ValidTenant(b.Tenant) {
		return refuseAt("tenant", ErrName, "%s is not a tenant ID", canon.Quote([]byte(b.Tenant)))
	}
	if err := b.checkKeys(); err != nil {
		return err
	}
	if t, n := b.AdminThreshold, uint64(b.AdminKeys.Len()); t < 1 || t > n || t > bundle.MaxThreshold { //nolint:gosec // Len is not negative
		return refuseAt("admin_threshold", ErrInvalid, "%d with %d admin keys, want 1 to the number of keys and at most %d", t, n, bundle.MaxThreshold)
	}
	if !lowerHex(b.Nonce, 2*NonceLen) {
		return refuseAt("nonce", ErrInvalid, "%s is not %d lower-case hexadecimal digits", canon.Quote([]byte(b.Nonce)), 2*NonceLen)
	}
	return nil
}

// checkKeys refuses a key field that is no key line and a key that 2 fields hold, counting a key and its FIDO twin as 1,
// so that routine_ca is never the vendor relay key or an admin key and no 2 admin keys are 1 secret.
func (b Binding) checkKeys() error {
	holder := map[string]string{}
	take := func(path, line string) error {
		k, err := names.KeyLine(line)
		if err != nil {
			return canon.At(path, err)
		}
		id := sshsig.SecretID(k)
		if first, dup := holder[id]; dup {
			return refuseAt(path, ErrKey, "is the same key as %s, and a key appears once in a binding", first)
		}
		holder[id] = path
		return nil
	}
	for i, line := range b.AdminKeys.All() {
		if err := take(canon.PathIndex("admin_keys", i), line); err != nil {
			return err
		}
	}
	if err := take("relay_key", b.RelayKey); err != nil {
		return err
	}
	return take("routine_ca", b.RoutineCA)
}

func NonceText(nonce [NonceLen]byte) string { return hex.EncodeToString(nonce[:]) }

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func refuseAt(path string, sentinel error, format string, args ...any) error {
	return canon.At(path, canon.Refuse(sentinel, format, args...))
}
