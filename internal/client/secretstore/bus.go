package secretstore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	busAddressVar = "DBUS_SESSION_BUS_ADDRESS"
	busSocketName = "bus"
)

// busPath is the unix socket of the session bus, from DBUS_SESSION_BUS_ADDRESS when set, else $XDG_RUNTIME_DIR/bus when
// that is a socket. Otherwise the result is [errAbsent], and it does not dial.
func busPath(getenv func(string) string) (string, error) {
	if addr := getenv(busAddressVar); addr != "" {
		path, err := unixSocketPath(addr)
		if err != nil {
			return "", fmt.Errorf("%s %s: %w", busAddressVar, canon.Quote([]byte(addr)), err)
		}
		return path, nil
	}
	dir := getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		return "", errAbsent
	}
	path := filepath.Join(dir, busSocketName)
	switch fi, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist), err == nil && fi.Mode().Type() != fs.ModeSocket:
		return "", errAbsent
	case err != nil:
		return "", fmt.Errorf("looking at %s: %w", path, err)
	}
	return path, nil
}

// unixSocketPath is the path in addr, which must be exactly 1 address of the form unix:path=P, optionally followed by a
// guid= key, with no escapes. The secret goes over this socket unencrypted, which is why only a socket in the file system
// is accepted.
func unixSocketPath(addr string) (string, error) {
	rest, ok := strings.CutPrefix(addr, "unix:")
	switch {
	case !ok:
		return "", errors.New("it is not a unix: address")
	case strings.Contains(rest, ";"):
		return "", errors.New("it is a list of addresses, and only 1 is accepted")
	}
	keys := strings.Split(rest, ",")
	path, ok := strings.CutPrefix(keys[0], "path=")
	switch {
	case !ok:
		return "", errors.New("it is not a path= address")
	case len(keys) > 2 || len(keys) == 2 && !strings.HasPrefix(keys[1], "guid="):
		return "", errors.New("it has a key other than a guid after the path")
	case !filepath.IsAbs(path) || strings.IndexFunc(path, notUnescaped) >= 0:
		return "", errors.New("its path is not an absolute path of plain characters")
	}
	return path, nil
}

// notUnescaped is whether r is outside the bytes that a D-Bus address may carry without an escape, less the backslash and
// the asterisk, which no socket path holds.
func notUnescaped(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	}
	return !strings.ContainsRune("-_/.", r)
}
