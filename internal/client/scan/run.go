package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/ownerssh"
)

const (
	// maxOutput bounds what 1 host may send back: 1,000 unit and cron files of 8,000 bytes sent as hex are about 23 MiB, and
	// 48 MiB leaves the rest room. A host that sends more is not read at all, because a cut section would look like a
	// smaller server.
	maxOutput = 48 << 20
	deadline  = 2 * time.Minute
	maxStderr = 4096
)

// ErrBadTarget is a host that is not a host name or ssh alias. [Reader.Read] wraps it with the host.
var ErrBadTarget = errors.New("not a host name or ssh alias")

// ValidTarget reports whether s is a host name or ssh alias, with an optional `user@` before it: letters, digits, dots,
// underscores and hyphens, starting with a letter or digit, so that s can never be read as an ssh option.
func ValidTarget(s string) bool {
	user, host, hasUser := strings.Cut(s, "@")
	if !hasUser {
		host = user
	}
	return len(s) <= 255 && validWord(host) && (!hasUser || validWord(user))
}

func validWord(s string) bool {
	if s == "" || !isLetter(s[0]) && strings.IndexByte(digits, s[0]) < 0 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !isLetter(c) && strings.IndexByte(digits+"._-", c) < 0 {
			return false
		}
	}
	return true
}

// Command is the ssh command line that runs for host; it starts with [ownerssh.Options] and never accepts or updates a host
// key by itself, so a host that fails verification is not read at all. With sudo the loader runs under `sudo -n`, which
// fails at once where sudo would ask for a password.
func Command(ctx context.Context, environ []string, host string, sudo bool) []string {
	loader := Loader
	if sudo {
		loader = "sudo -n " + Loader
	}
	argv := append([]string{"ssh"}, ownerssh.Options(ctx, environ)...)
	return append(argv, "-o", "StrictHostKeyChecking=yes", "--", host, loader)
}

// Reader runs the collector over ssh. Environ is the process environment, from which ssh gets only what OpenSSH needs.
type Reader struct {
	Environ  []string
	Sudo     bool
	Deadline time.Duration
	MaxBytes int
}

func NewReader(environ []string, sudo bool) Reader {
	return Reader{Environ: environ, Sudo: sudo, Deadline: deadline, MaxBytes: maxOutput}
}

// Read runs [Script] on host over ssh and returns what it printed. It refuses a host outside [ValidTarget] before ssh
// runs, and its error text holds only text of ours and ssh's first line of complaint, quoted and clipped.
func (r Reader) Read(ctx context.Context, host string) (string, error) {
	if !ValidTarget(host) {
		return "", fmt.Errorf("%w: %s", ErrBadTarget, canon.Quote([]byte(host)))
	}
	limits := ownerssh.Limits{Deadline: r.Deadline, MaxStdout: r.MaxBytes, MaxStderr: maxStderr}
	out, err := ownerssh.Run(ctx, Command(ctx, r.Environ, host, r.Sudo), strings.NewReader(Script()), r.Environ, limits)
	return string(out), err
}
