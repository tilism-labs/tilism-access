// Package relaypin is the table of vendor relay keys, by coordinator URL and pin together, that a release of the owner's
// tool carries. It is fixed when the release is built so that no coordinator, policy or token can name the key that
// anchors the owner's routine CA.
package relaypin

import (
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/pkg/hostedca"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/svc"
)

// Row is 1 entry of a table: a coordinator's service URL and pin, and the key line of the vendor relay key of the
// hosted CA behind it.
type Row struct {
	URL string
	Pin string
	Key string
}

// releaseRows are the rows of this release, 1 for each production deployment that hosts a CA. A test deployment gets no row,
// because a release that trusted its relay key would let whoever holds that key anchor the owner's routine CA.
var releaseRows = []Row{
	// The beta's coordination service, whose hosted CA holds the private key of this line.
	{
		URL: "https://api.access.tilism.dev:8443",
		Pin: "ca-sha256:483825b670f05d3ae939411327b46dfd6aa3c4ac788275c22e087744deeec31d",
		Key: "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBMLoBT97Y6VQ4PzoFGruDeD10Ruvfcv0st6l77CwoM8TLmzRD5EXi92nsb+GNHRzXEb1DVoM+d33Gut8BWa+05Bd0g+ndHKwSSYVAE3QVi3JYG41P6LTsGIYzBjr/u2Ngg== tlmaccess-vendor-relay",
	},
}

// Release is the table of this release. A release whose rows don't make a table has an empty one, which pins nothing.
func Release() Table {
	t, err := NewTable(releaseRows)
	if err != nil {
		return Table{}
	}
	return t
}

type coordinator struct{ url, pin string }

// pairOf is the 1 key of a row: the URL and the pin together, so that no row is found by either alone.
func pairOf(url, pin string) coordinator { return coordinator{url, pin} }

// Table is a set of rows by coordinator. The zero Table pins nothing.
type Table struct{ keys map[coordinator]ssh.PublicKey }

// NewTable builds a table from rows. A row whose key is no key line, or whose URL and pin pair another row has, is refused,
// because 2 services that share a pin must never share a vendor relay key.
func NewTable(rows []Row) (Table, error) {
	t := Table{keys: make(map[coordinator]ssh.PublicKey, len(rows))}
	for _, r := range rows {
		key, err := names.KeyLine(r.Key)
		if err != nil {
			return Table{}, fmt.Errorf("relaypin: the key of the row for %q: %w", r.URL, err)
		}
		at := pairOf(r.URL, r.Pin)
		if _, dup := t.keys[at]; dup {
			return Table{}, fmt.Errorf("relaypin: 2 rows for %q with the same pin", r.URL)
		}
		t.keys[at] = key
	}
	return t, nil
}

// Lookup is the vendor relay key of the row whose URL and pin are, byte for byte, those of s. A service with no row is
// [hostedca.ErrUnpinned], and the run makes no call.
func (t Table) Lookup(s *svc.Service) (ssh.PublicKey, error) {
	if s == nil {
		return nil, hostedca.ErrUnpinned
	}
	key, ok := t.keys[pairOf(s.URL(), s.Pin().String())]
	if !ok {
		return nil, fmt.Errorf("%w for the coordination service at %q", hostedca.ErrUnpinned, s.URL())
	}
	return key, nil
}
