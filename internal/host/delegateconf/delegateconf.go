//go:build unix

// Package delegateconf is the host's delegate.json, the owner's local checks that narrow what the host's delegate key
// signs. It is the 1 reader and the 1 writer of the file on the host.
package delegateconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/delegatecheck"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
)

const Name = "delegate.json"

type Runner interface {
	WriteFile(path string, data []byte, mode os.FileMode) error
	Mkdir(path string, mode os.FileMode) error
}

// Load reads delegate.json from etc, a directory that only root can replace. A file that is not there is [fs.ErrNotExist]
// and no other error is, so that a caller tells a missing file from one that cannot be used. A host that gets any error
// signs nothing.
func Load(etc string) (delegatecheck.Config, error) {
	path := filepath.Join(etc, Name)
	if why := rootowned.Problem(path); why != "" {
		return delegatecheck.Config{}, fmt.Errorf("%s can be replaced by someone other than root: %s", Name, why)
	}
	f, err := regfile.OpenNoFollow(regfile.FS(etc), Name)
	if errors.Is(err, fs.ErrNotExist) {
		return delegatecheck.Config{}, fs.ErrNotExist
	}
	if err != nil {
		return delegatecheck.Config{}, fmt.Errorf("open %s: %w", Name, err)
	}
	// Read 1 byte more than the cap, so that a longer file is seen to be longer and not read as a valid one.
	raw, err := regfile.Read(f, path, delegatecheck.MaxConfig+1)
	if err != nil {
		return delegatecheck.Config{}, fmt.Errorf("read %s: %w", Name, err)
	}
	return delegatecheck.Decode(raw)
}

// Write replaces delegate.json in etc with the file that raw says, and writes nothing when [delegatecheck.Decode]
// refuses raw. The file is 0600, since it names what the owner allows, and is replaced by rename so that [Load] reads
// the old file or the new one.
func Write(run Runner, etc string, raw []byte) error {
	c, err := delegatecheck.Decode(raw)
	if err != nil {
		return err
	}
	b, err := delegatecheck.Encode(c)
	if err != nil {
		return err
	}
	if err := run.Mkdir(etc, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("make %s: %w", etc, err)
	}
	if err := run.WriteFile(filepath.Join(etc, Name), b, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", Name, err)
	}
	return nil
}
