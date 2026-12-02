//go:build unix

package spool

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"

	"golang.org/x/sys/unix"
)

// Apply reads only FetcherKeyName, and only sync reads SyncKeyName.
const (
	SyncKeyName    = "key"
	FetcherKeyName = "key.pub"
)

const (
	syncDir       = "sync"
	syncDirMode   = 0o700
	fetcherKeyCap = 512
	etcDir        = "etc"
	etcMode       = 0o755
	configMode    = 0o644
)

var ErrNoFetcherKey = errors.New("spool: sync has no key yet")

// FetcherKey reads sync/key.pub under the inbox's open rules: sync's own 0700 directory, no link followed, and a
// regular file that sync owns with 1 link, of at most 512 bytes. The bytes are not parsed here, and it never opens
// sync/key.
func (s *Spool) FetcherKey() ([]byte, error) {
	fd, st, err := openDir(s.root, syncDir)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrNoFetcherKey
	}
	if err == nil {
		defer func() { _ = unix.Close(fd) }()
		err = checkDir(st, s.l.SyncUID, -1, syncDirMode)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrLayout, syncDir, err)
	}
	b, err := readRegular(fd, FetcherKeyName, s.l.SyncUID, fetcherKeyCap)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoFetcherKey
	}
	if err != nil {
		return nil, fmt.Errorf("spool: %s/%s: %w", syncDir, FetcherKeyName, err)
	}
	return b, nil
}

// WriteSyncConfig makes etc/sync.json hold c, and leaves the file alone when it already does, so that sync, which
// watches its mtime, is not woken for nothing. It refuses a config that [SyncSide.SyncConfig] would refuse.
func (s *Spool) WriteSyncConfig(c SyncConfig) error {
	want, err := c.Encode()
	if err != nil {
		return err
	}
	fd, err := s.ensureDir(s.root, etcDir, -1, etcMode)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	name := path.Base(SyncConfigName)
	if have, err := readRegular(fd, name, s.l.RootUID, int64(len(want))); err == nil && bytes.Equal(have, want) {
		return nil
	}
	return writeAtomic(fd, name, want, configMode, s.l.RootUID, -1)
}

// RemoveSyncConfig removes etc/sync.json and makes the removal durable, so that sync has no account to fetch from. A spool
// with no etc directory or no file is no error.
func (s *Spool) RemoveSyncConfig() error {
	fd, err := s.openOptional(s.root, etcDir, -1, etcMode)
	if fd < 0 || err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return errors.Join(unlinkFile(fd, path.Base(SyncConfigName)), syncDirFD(fd, etcDir))
}
