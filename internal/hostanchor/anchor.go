// Package hostanchor is the enrolment anchor that `tilism host add` writes to the standard input of `sudo -n
// tlmaccess-apply enroll`: who signs the server's first grants document, and where its sync process finds the
// coordinator.
package hostanchor

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const FormatVersion = 1

// MaxSize is the most bytes an anchor may have: 16 key lines and a root certificate in PEM, with room to spare.
const MaxSize = 64 << 10

// MaxCA is the most bytes of coordinator_ca as written, which is tighter than the 16 KiB of the anchor's other strings,
// so that sync.json carries it whole.
const MaxCA = 8 << 10

var limits = canon.Limits{MaxBytes: MaxSize, MaxDepth: 2, MaxKey: 16, MaxString: 16 << 10, MaxEntries: bundle.MaxAdminKeys,
	MaxValues: 32, MaxHeld: 256 << 10}

// ErrAnchor is an anchor that cannot enrol a host. Its text names the field and never quotes a key.
var ErrAnchor = errors.New("hostanchor: not an enrolment anchor")

// Anchor is a decoded enrolment anchor. Every field has passed the check of the package that owns its rule.
type Anchor struct {
	Tenant, Server string
	AdminKeys      []ssh.PublicKey
	Threshold      int
	// Version is the lowest version that the first grants document may have, 0 for none.
	Version     uint64
	Coordinator *svc.Service
	// CoordinatorCA is the root certificate in PEM that a ca-sha256 pin names, "" for a leaf pin. sync.json carries it as
	// given, since svc keeps only the parsed certificate.
	CoordinatorCA string
}

type file struct {
	AdminKeys      []string `bundle:"admin_keys"`
	CoordinatorCA  string   `bundle:"coordinator_ca,omitempty"`
	CoordinatorPin string   `bundle:"coordinator_pin"`
	CoordinatorURL string   `bundle:"coordinator_url"`
	Server         string   `bundle:"server"`
	Tenant         string   `bundle:"tenant"`
	Threshold      uint64   `bundle:"threshold"`
	V              uint64   `bundle:"v"`
	Version        uint64   `bundle:"version"`
}

// Decode reads an anchor and refuses, with [ErrAnchor], one that is not canonical, is of another format version, names a
// tenant that is not a lower-case UUID, holds a key line that does not parse, has admin keys and a threshold that
// [bundle.NewAnchor] refuses, or describes a coordinator that [svc.New] refuses.
func Decode(b []byte) (Anchor, error) {
	var f file
	if _, err := canon.Decode(b, limits, &f); err != nil {
		return Anchor{}, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	a, err := f.anchor()
	if err != nil {
		return Anchor{}, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	return a, nil
}

func (f file) anchor() (Anchor, error) {
	caSize, err := canon.WrittenLen(f.CoordinatorCA)
	if err != nil {
		return Anchor{}, fmt.Errorf("coordinator_ca: %w", err)
	}
	switch {
	case f.V != FormatVersion:
		return Anchor{}, fmt.Errorf("format version %d, and this host reads %d", f.V, FormatVersion)
	case !readauth.ValidTenant(f.Tenant):
		return Anchor{}, fmt.Errorf("tenant %s is not a lower-case UUID", canon.Quote([]byte(f.Tenant)))
	case f.Threshold > bundle.MaxAdminKeys: // backs up NewAnchor's own check, which the int conversion below must not wrap past
		return Anchor{}, fmt.Errorf("threshold %d is above the %d keys that an anchor may hold", f.Threshold, bundle.MaxAdminKeys)
	case caSize > MaxCA:
		return Anchor{}, fmt.Errorf("coordinator_ca is %d bytes as written, over the %d that an anchor may carry", caSize, MaxCA)
	}
	a := Anchor{Tenant: f.Tenant, Server: f.Server, Threshold: int(f.Threshold), Version: f.Version, CoordinatorCA: f.CoordinatorCA}
	for i, line := range f.AdminKeys {
		k, err := names.KeyLine(line)
		if err != nil {
			return Anchor{}, fmt.Errorf("admin key %d: %w", i, err)
		}
		a.AdminKeys = append(a.AdminKeys, k)
	}
	if _, err := bundle.NewAnchor(a.Tenant, a.Server, a.AdminKeys, a.Threshold, a.Version); err != nil {
		return Anchor{}, err
	}
	coord, err := svc.New(f.CoordinatorURL, f.CoordinatorPin, f.CoordinatorCA, "")
	if err != nil {
		return Anchor{}, fmt.Errorf("coordinator: %w", err)
	}
	a.Coordinator = coord
	return a, nil
}

func fileOf(a Anchor) (file, error) {
	if a.Coordinator == nil {
		return file{}, fmt.Errorf("%w: no coordinator", ErrAnchor)
	}
	if a.Threshold < 0 {
		return file{}, fmt.Errorf("%w: a threshold of %d is not a threshold", ErrAnchor, a.Threshold)
	}
	f := file{CoordinatorCA: a.CoordinatorCA, CoordinatorPin: a.Coordinator.Pin().String(), CoordinatorURL: a.Coordinator.URL(),
		Server: a.Server, Tenant: a.Tenant, Threshold: uint64(a.Threshold), V: FormatVersion, Version: a.Version}
	for _, k := range a.AdminKeys {
		f.AdminKeys = append(f.AdminKeys, keyLine(k))
	}
	return f, nil
}

// Encode is the bytes of a, which [Decode] reads back as a. It refuses what Decode would refuse, so that the client
// never sends an anchor that the host must turn away.
func Encode(a Anchor) ([]byte, error) {
	f, err := fileOf(a)
	if err != nil {
		return nil, err
	}
	b, err := canon.Encode(&f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnchor, err)
	}
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}
