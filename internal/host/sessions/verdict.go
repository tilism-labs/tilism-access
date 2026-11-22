package sessions

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/report"
)

// errUnreadable is an auth file that holds no authentication it can name: no line, a publickey line that is not a user
// certificate or a key, or a certificate whose signature does not verify.
var errUnreadable = errors.New("auth info holds no readable authentication")

type judge struct {
	procs    platform.Processes
	logins   Logins
	at       uint64
	revoked  revocations
	unproven int
}

// authGrace is how long after the privileged sshd started that a missing or unusable auth file does not end the
// session, because sshd may not have written it yet.
const authGrace = 30 * time.Second

// verdict says whether c ends, and else why it was left alone as a danger line, or "" when there is no reason.
// Revocation is judged on sshd's line alone, and the account-owned auth file counts only for a certificate's end when
// it names the line's certificate. A failure the account can cause ends the session once the grace is over, and one it
// cannot cause ends nothing and is a danger line.
func (j *judge) verdict(ctx context.Context, c connection) (end bool, danger string) {
	login, ok, err := j.logins.Accepted(ctx, c.top.PID, c.top.Start)
	if err != nil || !ok {
		j.unproven++
		return false, ""
	}
	if j.revoked.hit(login) {
		return true, ""
	}
	if !login.Cert {
		return false, ""
	}
	cert, gone := j.opening(ctx, c, login)
	switch {
	case cert != nil:
		return j.expired(cert), ""
	case j.inGrace(c):
		return false, ""
	case gone:
		return true, ""
	}
	return false, fmt.Sprintf("sshd process %d: no auth file of its session that holds the certificate that sshd logged for it could be read (the connection has no process of the account's, or the host failed to read), so its end cannot be checked and the session is left alone", c.top.PID)
}

// inGrace is whether the run is less than authGrace after c's privileged sshd started. A host that knows no time (0) is
// always in it, so that no session ends on an unknown clock.
func (j *judge) inGrace(c connection) bool {
	return j.at < uint64(max(c.top.Start.Add(authGrace).Unix(), 0))
}

// opening is the certificate that login names, read from the auth files that c carries through c's privileged process, and nil when no
// file holds it. gone is whether that is the account's doing with no read failing for a reason of the host's, and a connection with no
// process of the account's is not.
func (j *judge) opening(ctx context.Context, c connection, login report.Acceptance) (cert *ssh.Certificate, gone bool) {
	gone = len(c.paths) > 0 || (c.children > 0 && !c.carried)
	for _, path := range c.paths {
		got, err := j.read(ctx, c.top.PID, path)
		switch {
		case err == nil && got != nil && names(got, login):
			return got, false
		case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errUnreadable) && !errors.Is(err, platform.ErrAuthFile):
			gone = false
		}
	}
	return nil, gone
}

func names(c *ssh.Certificate, login report.Acceptance) bool {
	return ssh.FingerprintSHA256(c.Key) == login.Key && ssh.FingerprintSHA256(c.SignatureKey) == login.CA &&
		c.Serial == login.Serial && c.KeyId == login.ID
}

// read is the certificate that the auth file at path holds, nil for an auth file with no certificate, and errUnreadable
// or the platform's error for one that cannot be read.
func (j *judge) read(ctx context.Context, pid int, path string) (*ssh.Certificate, error) {
	raw, err := j.procs.ReadAuth(ctx, pid, path)
	if err != nil {
		return nil, err
	}
	return parseAuth(raw)
}

// parseAuth returns the user certificate of the first `publickey` line that ExposeAuthInfo wrote, and nil for a file
// whose lines name no certificate.
func parseAuth(raw []byte) (*ssh.Certificate, error) {
	seen := false
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		seen = true
		rest, ok := strings.CutPrefix(l, "publickey ")
		if !ok {
			continue
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			return nil, errUnreadable
		}
		if c, ok := pk.(*ssh.Certificate); ok {
			if c.CertType != ssh.UserCert || !signatureHolds(c) {
				return nil, errUnreadable
			}
			return c, nil
		}
	}
	if !seen {
		return nil, errUnreadable
	}
	return nil, nil
}

// signatureHolds is whether the signature of c verifies under its own signature key, so a certificate counts as what
// its CA signed and never as what the account's file says. Validity is judged apart, by expired.
func signatureHolds(c *ssh.Certificate) bool {
	crit := make([]string, 0, len(c.CriticalOptions))
	for k := range c.CriticalOptions {
		crit = append(crit, k)
	}
	principal := ""
	if len(c.ValidPrincipals) > 0 {
		principal = c.ValidPrincipals[0]
	}
	at := time.Unix(int64(c.ValidAfter), 0) //nolint:gosec // G115: a certificate time is a Unix second that fits
	chk := &ssh.CertChecker{SupportedCriticalOptions: crit, Clock: func() time.Time { return at }}
	return chk.CheckCert(principal, c) == nil
}

// expired is whether the time of the run is at or after c's end. A host that knows no time (0) expires none, since
// signatureHolds has refused a certificate that ends at 0.
func (j *judge) expired(c *ssh.Certificate) bool {
	return j.at >= c.ValidBefore
}
