package generation

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	tlnames "github.com/tilism-labs/tilism-access/internal/names"
)

const maxReason = 200

// sshdTest runs `sshd -t` and then the lockout checks on the staged drop-in bytes, never on a drop-in built again from the
// host's lists, which could differ.
func (c *checker) sshdTest(ctx context.Context, dir string) error {
	drop := c.out.Files[render.DropInFile]
	cand := []byte(strings.ReplaceAll(string(drop.Data), c.live+"/", dir+"/"))
	return c.withFile(dir, cand, func(staged string) error {
		config, err := c.sshd.Candidate(staged)
		if err != nil {
			return c.unjudged(err, drop.Data)
		}
		return c.withFile(dir, []byte(config), func(path string) error {
			if out, err := c.combined(ctx, "sshd", "-t", "-f", path); err != nil {
				return sshdFailure(out, err)
			}
			if c.lockout == nil {
				return nil
			}
			dangers, err := c.lockout(ctx, path, cand)
			c.dangers = dangers
			return err
		})
	})
}

// unjudged skips the check only for a drop-in that is byte for byte the live generation's, since a refusal there would stop a
// KRL that revokes a key from landing, and any other drop-in fails closed. A main config that never includes the drop-in, and
// a widening, never take the skip.
func (c *checker) unjudged(err error, drop []byte) error {
	if errors.Is(err, sshdconf.ErrNotIncluded) || c.widening {
		return fmt.Errorf("%w: %w", ErrSshdConfig, err)
	}
	if same, lerr := c.store.liveHolds(render.DropInFile, drop); lerr == nil && same {
		c.skipped = "sshd -t was skipped, since the drop-in is the live one and the sshd configuration cannot be read: " + tlnames.Plain(err.Error(), maxReason)
		return nil
	}
	return fmt.Errorf("%w: %w", ErrSshdConfig, err)
}

var refusal = regexp.MustCompile(`(\S+) line ([0-9]+): (.*)`)

// sshdFailure is ErrSshdRefused only when sshd exited with a status, which is its own verdict. A process that a timeout
// killed or a program that never ran gives no verdict.
func sshdFailure(out []byte, err error) error {
	sentinel := ErrSshdConfig
	if code, exited := runner.ExitCode(err); exited && code > 0 {
		sentinel = ErrSshdRefused
	}
	if m := refusal.FindSubmatch(out); m != nil {
		return failure(sentinel, fmt.Sprintf("sshd -t: %s line %s", canon.Quote([]byte(path.Base(string(m[1])))), m[2]), m[3], err)
	}
	return failure(sentinel, "sshd -t", out, err)
}
