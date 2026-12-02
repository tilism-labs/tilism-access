package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const caRemovedDir = "ca-removed"

// maxCARemovedKeys bounds a mark, which gains at most 4 keys for each removal, so that a mark of 100 removals reads and a
// directory that something else filled costs a bounded read.
const (
	maxCARemovedKeys = 512
	maxCARemovedKey  = 4 << 10
)

// ErrCARemoved is a report whose routine CA key or relay key is a key of the server's removal mark: `tilism ca uninstall`
// deleted that pair, and naming it again would put a key that was thought stolen back into the policy.
var ErrCARemoved = errors.New("publish: the server's report names a routine CA key that tilism ca uninstall removed")

// caRemovedPath requires that server has passed [checkHostName] first, so it names 1 directory.
func caRemovedPath(owner, server string) string { return filepath.Join(owner, caRemovedDir, server) }

// caRemovedName is the SHA-256 of k's wire() encoding in hex, so that 1 key is 1 file whatever its comment.
func caRemovedName(k ssh.PublicKey) string {
	sum := sha256.Sum256(k.Marshal())
	return hex.EncodeToString(sum[:])
}

// caRemoved is the keys of server's removal mark, none when it has no mark. Every entry but a temporary file must be a key's
// file under its own name, so that a damaged mark refuses `ca host` rather than passing it.
func caRemoved(owner, server string) ([]ssh.PublicKey, error) {
	dir := caRemovedPath(owner, server)
	entries, err := readDirAtMost(dir, maxCARemovedKeys+1)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("the removal mark of %s: %w", server, err)
	case len(entries) > maxCARemovedKeys:
		return nil, fmt.Errorf("the removal mark of %s holds more than the %d files that a mark holds", server, maxCARemovedKeys)
	}
	var keys []ssh.PublicKey
	for _, e := range entries {
		if localstate.IsTemp(e.Name()) {
			continue
		}
		raw, err := localstate.ReadRegularFile(filepath.Join(dir, e.Name()), maxCARemovedKey)
		if err != nil {
			return nil, fmt.Errorf("the removal mark of %s: %w", server, err)
		}
		k, err := names.KeyLine(strings.TrimSuffix(string(raw), "\n"))
		if err != nil {
			return nil, fmt.Errorf("the removal mark of %s, %s: %w", server, e.Name(), err)
		}
		if caRemovedName(k) != e.Name() {
			return nil, fmt.Errorf("the removal mark of %s holds %s, which is not the name of the key that it holds", server, e.Name())
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func readDirAtMost(dir string, n int) ([]fs.DirEntry, error) {
	d, err := os.Open(dir) //nolint:gosec // G304: dir is the owner state's mark of a server whose name is a host name
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	entries, err := d.ReadDir(n)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return entries, err
}

// markCARemoved adds keys to server's removal mark, each in a file of its own, so that 2 runs need no lock between them and
// the mark only grows.
func markCARemoved(owner, server string, keys ...ssh.PublicKey) error {
	dir := caRemovedPath(owner, server)
	for _, k := range keys {
		if k == nil {
			continue
		}
		if err := localstate.WriteFile(filepath.Join(dir, caRemovedName(k)), []byte(hostreport.BareLine(k)+"\n")); err != nil {
			return fmt.Errorf("the removal mark of %s: %w", server, err)
		}
	}
	return nil
}

func isRemoved(k hostreport.CAKeys, removed []ssh.PublicKey) bool {
	return slices.ContainsFunc(removed, func(r ssh.PublicKey) bool {
		return caRemovedName(r) == caRemovedName(k.Pub) || caRemovedName(r) == caRemovedName(k.RelayPub)
	})
}
