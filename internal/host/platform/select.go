package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// ErrInvalid is the refusal of a selection: the pinned variant or its profile cannot be used. The host applies nothing,
// and live sshd state is left as it is.
var ErrInvalid = errors.New("platform: profile_invalid")

// Facts are what detection reads from root-owned places. They pick a compiled variant and nothing else: they are
// root-writable text, so they never supply a command or a path.
type Facts struct {
	OS     string
	ID     string
	Marker string
}

// String is the form a host pins, quoted so that no value can be read as another field.
func (f Facts) String() string { return fmt.Sprintf("os=%q id=%q marker=%q", f.OS, f.ID, f.Marker) }

// Variant is one compiled variant of an OS. New is given the checked host, which refuses a file that someone other than
// root could replace, and raw, the file system that Select was given, for a read that judges its own directory and
// descriptor.
type Variant struct {
	Match   func(Facts) bool
	Profile []byte
	New     func(p Profile, host, raw fs.FS) Platform
}

// OS is what a per-OS package offers: how to read the facts, and its variants, tried in order with the first match
// winning.
type OS struct {
	Detect   func(host fs.FS) (Facts, error)
	Variants []Variant
}

type Pin struct {
	Variant string
	SHA256  string
	Facts   string
}

type Selection struct {
	Platform Platform
	// Pin is what the host should hold. The caller records it only while Drift is empty.
	Pin Pin
	// Drift is "" or why the detection facts no longer match the pin. While it is set the host still narrows and
	// revokes, and refuses what widens access or touches accounts until the owner enrols again.
	Drift string
}

// rootOwned is a host whose files are read only where problem says that nobody but root could replace them, so that a
// fact read from it cannot have been planted by a local user. Lstat is the one exception.
type rootOwned struct {
	host    fs.FS
	problem func(path string) string
}

// RootOwned is host read as [Select] reads it, only where problem says that nobody but root could replace the path.
func RootOwned(host fs.FS, problem func(path string) string) fs.FS { return rootOwned{host, problem} }

func (r rootOwned) check(op, name string) error {
	if why := r.problem("/" + name); why != "" {
		return &fs.PathError{Op: op, Path: name, Err: errors.New(why)}
	}
	return nil
}

func (r rootOwned) Open(name string) (fs.File, error) {
	if err := r.check("open", name); err != nil {
		return nil, err
	}
	return r.host.Open(name)
}

// Lstat makes rootOwned an fs.ReadLinkFS and is the one read that skips the root-owned rule. It answers only whether a
// path exists, and a planted file or directory can only add to what the host refuses, so a local user cannot use it to
// widen access.
func (r rootOwned) Lstat(name string) (fs.FileInfo, error) {
	return fs.Lstat(r.host, name)
}

func (r rootOwned) ReadLink(name string) (string, error) {
	if err := r.check("readlink", name); err != nil {
		return "", err
	}
	return fs.ReadLink(r.host, name)
}

// Select chooses and builds the platform of host: with no pin it takes the first variant that matches and fails closed
// on unreadable facts or no match, and with a pin it builds exactly the pinned variant. A change in the facts or the
// profile's digest is Drift, not an error, so that a revocation can still land. Every error wraps ErrInvalid.
func Select(host fs.FS, o OS, pin *Pin, problem func(path string) string) (*Selection, error) {
	profiles := make([]Profile, len(o.Variants))
	seen := map[string]bool{}
	for i, v := range o.Variants {
		p, err := DecodeProfile(v.Profile)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if seen[p.Variant] {
			return nil, fmt.Errorf("%w: 2 variants are named %q", ErrInvalid, p.Variant)
		}
		seen[p.Variant] = true
		profiles[i] = p
	}
	raw := host
	host = RootOwned(raw, problem)
	facts, ferr := o.Detect(host)
	if pin == nil {
		if ferr != nil {
			return nil, fmt.Errorf("%w: cannot detect the platform: %w", ErrInvalid, ferr)
		}
		for i, v := range o.Variants {
			if v.Match(facts) {
				return build(host, raw, v, profiles[i], Pin{Facts: facts.String()}, "", problem)
			}
		}
		return nil, fmt.Errorf("%w: no variant for %s", ErrInvalid, facts)
	}
	for i, v := range o.Variants {
		if profiles[i].Variant == pin.Variant {
			return build(host, raw, v, profiles[i], *pin, drift(facts, ferr, *pin, SHA256(v.Profile)), problem)
		}
	}
	return nil, fmt.Errorf("%w: pinned variant %q is not in this binary", ErrInvalid, pin.Variant)
}

// drift says why the pin no longer describes this host and this binary, or "". A changed digest is reported and never
// taken in silently, because a binary that changes a variant's values changes what the host trusts.
func drift(facts Facts, ferr error, pin Pin, digest string) string {
	switch {
	case ferr != nil:
		return "the detection facts cannot be read now: " + ferr.Error()
	case facts.String() != pin.Facts:
		return fmt.Sprintf("the detection facts changed: pinned %q, now %q", pin.Facts, facts)
	case digest != pin.SHA256:
		return fmt.Sprintf("the profile changed: pinned digest %q, now %q", pin.SHA256, digest)
	}
	return ""
}

// build builds the variant's platform from its decoded profile, and refuses a profile that names a path someone other
// than root could replace and a platform of an unknown version.
func build(host, raw fs.FS, v Variant, p Profile, pin Pin, driftWhy string, problem func(string) string) (*Selection, error) {
	var bad []string
	for _, path := range p.Paths() {
		if why := problem(path); why != "" && !slices.Contains(bad, why) {
			bad = append(bad, why)
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(bad, "; "))
	}
	pl := v.New(p, host, raw)
	if got := pl.Version(); got != Version {
		return nil, fmt.Errorf("%w: %w: the platform speaks version %d, this core knows %d", ErrInvalid, ErrUnknownVersion, got, Version)
	}
	pin.Variant, pin.SHA256 = p.Variant, SHA256(v.Profile)
	return &Selection{Platform: pl, Pin: pin, Drift: driftWhy}, nil
}
