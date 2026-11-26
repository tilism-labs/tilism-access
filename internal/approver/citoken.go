package approver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/daemon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	// hashPrefix starts the hash of a token in the token file, which holds nothing that works as a token.
	hashPrefix   = "sha256:"
	maxTokenFile = 1 << 20
	lockWait     = 5 * time.Second
	lockPoll     = 10 * time.Millisecond

	// MaxCITokenLife is the longest that a CI token may have left when the CI check accepts it, so that a token that leaks
	// is useful for an hour at most.
	MaxCITokenLife = time.Hour
)

// ErrCIToken is a request whose CI token the owner's file does not accept. Its text never holds the token.
var ErrCIToken = errors.New("approver: the CI token is not accepted")

// CIToken is the owner's optional check that a request carries a CI token which the token file lists, as "sha256:<hex> <expiry in unix
// seconds>" lines, and that spends it. A CI system that adds lines must hold the exclusive flock on the file's name with ".lock" added, because
// a spend replaces the file by a rename.
type CIToken struct{ path string }

// NewCIToken is the check for the token file at path. It refuses with [ErrConfig] the file that [CIToken.read] refuses, which
// is the same test that every spend makes.
func NewCIToken(ctx context.Context, path string) (*CIToken, error) {
	c := &CIToken{path: path}
	if _, err := c.read(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return c, nil
}

type tokenLine struct {
	raw, hash string
	expires   int64
}

// read is the lines of the token file, judged on every spend because the owner's CI tool rewrites it while the approver
// runs. The file is judged open and opened relative to the judged directory ([openTrustedAt]), so no rename slips another
// in, and any malformed line makes the whole file an error.
func (c *CIToken) read(ctx context.Context) ([]tokenLine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := openTrusted(filepath.Dir(c.path), tokenDirTrust)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	file, err := openTrustedAt(int(dir.Fd()), filepath.Base(c.path), tokenFileTrust, os.Getuid())
	if err != nil {
		return nil, err
	}
	raw, err := readJudged(file, tokenFileTrust, maxTokenFile)
	if err != nil {
		return nil, err
	}
	var lines []tokenLine
	for i, l := range strings.SplitAfter(string(raw), "\n") {
		if l == "" {
			continue
		}
		hash, exp, _ := strings.Cut(strings.TrimSuffix(l, "\n"), " ")
		// ParseUint takes no sign, so that a line has 1 spelling, and 63 bits, so that the expiry fits an int64.
		n, perr := strconv.ParseUint(exp, 10, 63)
		if !strings.HasSuffix(l, "\n") || !strings.HasPrefix(hash, hashPrefix) || !names.ValidHex32(hash[len(hashPrefix):]) || perr != nil || n == 0 {
			return nil, fmt.Errorf("%s: line %d is not a sha256 hash and an expiry", tokenFileTrust.name, i+1)
		}
		lines = append(lines, tokenLine{raw: l, hash: hash, expires: int64(n)})
	}
	return lines, nil
}

// spend accepts token when the file lists it with an expiry after now and at most [MaxCITokenLife] ahead, and removes its lines under the
// exclusive lock, so only 1 approver gets it. It runs after every other check and [Approver.sign], and before
// [approvaljournal.Journal.Sign]: spending after the journal line could leave a certificate and a token that works again.
func (c *CIToken) spend(ctx context.Context, token string, now time.Time) error {
	if token == "" {
		return fmt.Errorf("%w: the request carries none", ErrCIToken)
	}
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	lock, err := lockFile(ctx, c.path+".lock")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCIToken, err)
	}
	defer func() { _ = lock.Close() }()

	lines, err := c.read(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCIToken, err)
	}
	sum := sha256.Sum256([]byte(token))
	want := hashPrefix + hex.EncodeToString(sum[:])
	var kept []byte
	var found *tokenLine
	for i, l := range lines {
		if l.hash != want {
			kept = append(kept, l.raw...)
		} else if found == nil {
			found = &lines[i]
		}
	}
	switch {
	case found == nil:
		return fmt.Errorf("%w: it is not listed", ErrCIToken)
	case found.expires <= now.Unix():
		return fmt.Errorf("%w: it has expired", ErrCIToken)
	case found.expires > now.Add(MaxCITokenLife).Unix():
		return fmt.Errorf("%w: it expires later than %s ahead", ErrCIToken, MaxCITokenLife)
	}
	if err := localstate.WriteFile(c.path, kept); err != nil {
		return fmt.Errorf("%w: %w", ErrCIToken, err)
	}
	return nil
}

// lockFile takes the exclusive flock on path, waiting until ctx ends, because a blocking flock cannot be cancelled. The
// lock ends with the returned lock's close, or with the process.
func lockFile(ctx context.Context, path string) (*daemon.Lock, error) {
	for {
		f, err := daemon.TakeLock(path)
		if !errors.Is(err, ErrLocked) {
			return f, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the lock on the token file: %w", ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}
