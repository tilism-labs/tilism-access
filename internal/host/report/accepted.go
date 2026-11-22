//go:build unix

package report

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/sshdlog"
)

// ErrClaimsOnly means that the host's login log is a file that any local process can write, so no line of it proves
// who logged in.
var ErrClaimsOnly = errors.New("report: the login log is a file that any local process can write")

// errNoProcess is a lookup without the pid and the start that name 1 process, which would match another one's lines.
var errNoProcess = errors.New("report: a login is looked up by the pid and the start of its process")

// plainLogin is the line that sshd logs for a login with a key that is not a certificate. It is anchored, so a
// certificate's longer line is never read as this one.
var plainLogin = regexp.MustCompile(`^\S+ (?:sshd|sshd-session)(?:\[\d+\])?: Accepted publickey for \S+ from \S+ port \d+ ssh2: \S+ (SHA256:\S+)$`)

type Acceptance struct {
	// Key is the SHA256 fingerprint of the key that authenticated: the user's key, or the key that a certificate
	// certifies.
	Key    string
	Cert   bool
	CA, ID string
	Serial uint64
}

// Accepted is the login that opened the connection whose privileged sshd process is pid, from the journal lines that
// [sshdlog.Match] proves are sshd's, read from start on so that a pid that an older process had is not read. The bool
// is false when the journal holds no such line, or more than 1. [ErrClaimsOnly] means that the host's log cannot prove
// a login.
func (r Reader) Accepted(ctx context.Context, pid int, start time.Time) (Acceptance, bool, error) {
	if len(r.Log.JournalExes) == 0 {
		return Acceptance{}, false, ErrClaimsOnly
	}
	if pid <= 0 || start.IsZero() {
		return Acceptance{}, false, errNoProcess
	}
	since := max(start.Unix(), 0)
	args := append([]string{"--since=@" + strconv.FormatInt(since, 10), "_PID=" + strconv.Itoa(pid)}, sshdlog.Match(r.Log.JournalExes)...)
	entries, _, err := r.journalctl(ctx, args...)
	if err != nil {
		return Acceptance{}, false, err
	}
	var found []Acceptance
	for _, e := range entries {
		if line, ok := journalLine(e); ok {
			if a, ok := acceptedLine(line.Text); ok {
				found = append(found, a)
			}
		}
	}
	if len(found) != 1 {
		return Acceptance{}, false, nil
	}
	return found[0], true, nil
}

// acceptedLine reads an "Accepted publickey" line with the patterns of [BuildLogins], and undoes sshd's escaping of the
// ID so that it compares with the ID in a certificate and in a revocation.
func acceptedLine(text string) (Acceptance, bool) {
	if m := certLogin.FindStringSubmatch(text); m != nil {
		serial, err := strconv.ParseUint(m[6], 10, 64)
		return Acceptance{Key: m[4], Cert: true, CA: m[7], ID: unvis(m[5]), Serial: serial}, err == nil
	}
	if m := plainLogin.FindStringSubmatch(text); m != nil {
		return Acceptance{Key: m[1]}, true
	}
	return Acceptance{}, false
}

// unvis undoes the escaping that sshd puts on every message it sends to syslog (strnvis with VIS_CSTYLE, VIS_NL, VIS_TAB
// and VIS_OCTAL). A backslash that starts no escape is kept, since sshd writes none.
func unvis(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if c, ok := visControl(s[i+1]); ok {
			b.WriteByte(c)
			i++
			continue
		}
		if n, err := strconv.ParseUint(s[i+1:min(i+4, len(s))], 8, 8); err == nil && i+4 <= len(s) {
			b.WriteByte(byte(n))
			i += 3
			continue
		}
		b.WriteByte('\\')
	}
	return b.String()
}

func visControl(c byte) (byte, bool) {
	switch c {
	case '\\':
		return '\\', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 'b':
		return '\b', true
	case 'a':
		return '\a', true
	case 'v':
		return '\v', true
	case 't':
		return '\t', true
	case 'f':
		return '\f', true
	}
	return 0, false
}
