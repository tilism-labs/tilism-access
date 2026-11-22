package hosts

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrNoVouch is a host whose pin does not vouch for its key, so that no certificate may be made for it.
var ErrNoVouch = errors.New("hosts: the host's pin does not vouch for its key")

// ErrIssueTime is an issue time that no host certificate may be made at: one at or after the end of the policy, or so early
// that the start of the certificate would be before 1970.
var ErrIssueTime = errors.New("hosts: no host certificate can be issued at this time")

// maxCertSeconds is the most that a helper signs for a host certificate: 94,608,000 seconds (3 x 365 days), counted from
// valid_after to valid_before. The helper names the same bound in its own constant.
const maxCertSeconds int64 = 94_608_000

// BuildCerts returns, by host name, the unsigned certificate of every host that doc holds and the store pins with a vouching
// pin, and none for any other host. Each ends with doc, or [maxCertSeconds] after it starts if the policy lasts longer. It
// is [ErrInvalid] when the store fails its validation and [ErrIssueTime] when now is at or after doc.Expires, and then
// returns no certificate.
func BuildCerts(store Hosts, doc policydoc.Doc, now time.Time) (map[string]*ssh.Certificate, error) {
	if err := store.validate(); err != nil {
		return nil, err
	}
	if now.Unix() >= doc.Expires {
		return nil, fmt.Errorf("%w: the policy ended at %s", ErrIssueTime, time.Unix(doc.Expires, 0).UTC().Format(time.RFC3339))
	}
	certs := make(map[string]*ssh.Certificate)
	for e := range doc.Hosts.All() {
		host, enrolled := store[e.Name]
		if !enrolled || !host.Pin.Vouches() {
			continue
		}
		cert, err := buildCert(e.Name, host, e.Value, doc.Expires, now)
		if err != nil {
			return nil, err
		}
		certs[e.Name] = cert
	}
	return certs, nil
}

// buildCert refuses a host whose pin does not vouch with [ErrNoVouch], which is [BuildCerts]' own rule again for a caller
// that skips it, and a now before 1970 with [ErrIssueTime].
func buildCert(name string, h Host, ph policydoc.Host, expires int64, now time.Time) (*ssh.Certificate, error) {
	if !h.Pin.Vouches() {
		return nil, fmt.Errorf("%w: host %s is pinned %s", ErrNoVouch, quote(name), h.Pin)
	}
	key, err := names.KeyLine(h.Key)
	if err != nil {
		return nil, fmt.Errorf("hosts: the key of host %s: %w", quote(name), err)
	}
	validAfter := now.Add(-certshape.Leeway).Unix()
	if validAfter < 0 {
		return nil, fmt.Errorf("%w: the clock is before 1970", ErrIssueTime)
	}
	// Both ends come from validAfter, which is what a helper measures from, so validBefore - validAfter never exceeds
	// maxCertSeconds.
	validBefore := min(expires, validAfter+maxCertSeconds)
	keyID, principals := CertNames(name, ph)
	return &ssh.Certificate{
		Key:             key,
		Serial:          0,
		CertType:        ssh.HostCert,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(validAfter),
		ValidBefore:     uint64(validBefore), //nolint:gosec // G115: expires is after now, and validAfter is not negative, so both are positive
	}, nil
}

// ValidSSHHost reports whether s is a host name or an IP address in its 1 spelling: what a host's ssh `HostName` may be given and
// what the `%n` of the `Match exec` line that runs `ensure` may carry.
func ValidSSHHost(s string) bool { return names.ValidHost(s) || policydoc.ValidAddr(s) }

// CertNames is the key ID and principals of the host certificate of name: the key ID is name, and the principals are name,
// then ph's names, then its addresses, in the policy's order.
func CertNames(name string, ph policydoc.Host) (keyID string, principals []string) {
	principals = []string{name}
	for _, list := range []policydoc.List[string]{ph.Names, ph.Addrs} {
		for _, p := range list.All() {
			principals = append(principals, p)
		}
	}
	return name, principals
}
