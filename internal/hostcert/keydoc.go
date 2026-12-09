package hostcert

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// ErrKeyDoc is a host key document that the owner's tool will not build, because a reader would refuse it or it would
// name a key that no host signs its reports with.
var ErrKeyDoc = errors.New("hostcert: host key document refused")

// NewKeyDoc builds the canonical host key document of host in tenant that the owner signs in [hostreport.NamespaceHostKey],
// naming reportKey and never sshd's host key. reportKey must be of [names.ReportKey], and the bytes are returned only when
// [hostreport.DecodeKeyDoc] reads them back as built.
func NewKeyDoc(tenant, host string, reportKey ssh.PublicKey, now time.Time) ([]byte, error) {
	if !names.ReportKey.Allows(reportKey) {
		return nil, fmt.Errorf("%w: the report key must be an %s key", ErrKeyDoc, names.ReportKey.Wanted())
	}
	doc := hostreport.KeyDoc{
		Host:   host,
		Key:    strings.TrimSpace(string(ssh.MarshalAuthorizedKey(reportKey))),
		Tenant: tenant,
		TS:     uint64(now.Unix()), //nolint:gosec // G115: a negative time wraps over the format's cap, which the encoder refuses
	}
	raw, err := canon.Encode(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyDoc, err)
	}
	back, err := hostreport.DecodeKeyDoc(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyDoc, err)
	}
	if back != doc {
		return nil, fmt.Errorf("%w: the document does not read back as the one that was built", ErrKeyDoc)
	}
	return raw, nil
}
