package generation

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/host/render"
)

// ErrNoKRLListing is a host whose ssh-keygen cannot list a key revocation list, as OpenSSH 8.2's cannot. It refuses the
// host and not any one document, so it does not wrap [ErrKRL]: the host's status must not read as if a document were bad.
var ErrNoKRLListing = errors.New("this host's OpenSSH can't list a key revocation list; tilism access needs OpenSSH 8.4 or later")

const krlListingHeader = "# KRL version "

// RequireKRLListing is nil when the host's ssh-keygen lists a key revocation list; one that cannot exits 0 on `ssh-keygen
// -Q -l` without loading the list, so the check would pass a list that sshd cannot load. It lists an empty list built in
// dir, which only root may replace, and requires the header that OpenSSH 8.2 does not print. A tool that fails is
// [ErrNoKRLListing]; a scratch file that cannot be written is an error that does not wrap it.
func RequireKRLListing(ctx context.Context, run Runner, dir string) error {
	c := &checker{run: run}
	krl := filepath.Join(dir, render.KRLFile)
	return c.withFile(dir, nil, func(spec string) error {
		err := c.listEmpty(ctx, krl, spec)
		if rerr := run.Remove(krl); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
		return err
	})
}

func (c *checker) listEmpty(ctx context.Context, krl, spec string) error {
	if out, err := c.combined(ctx, "ssh-keygen", "-k", "-f", krl, "-z", "0", spec); err != nil {
		return failure(ErrNoKRLListing, "build an empty list", out, err)
	}
	out, err := c.combined(ctx, "ssh-keygen", "-Q", "-l", "-f", krl)
	if err != nil || !bytes.Contains(out, []byte(krlListingHeader)) {
		return failure(ErrNoKRLListing, "list an empty list", out, err)
	}
	return nil
}
