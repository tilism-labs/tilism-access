package join

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
)

// ErrTokenFilePath is a FILE that is not an absolute path. It repeats nothing of the path, because a device token typed
// where a path goes would be repeated.
var ErrTokenFilePath = errors.New("the device token file's path is not an absolute path")

var ErrTokenFileSize = fmt.Errorf("the device token file is over %d bytes, so it is no device token", machine.MaxToken)

// ReadDeviceTokenFile reads the device token in the file at path, an absolute path, opened by [localstate.OpenPrivateFile],
// which refuses a link and a file that is not a private regular file of this user. A file over [machine.MaxToken] bytes is
// [ErrTokenFileSize] before anything is decoded. No refusal repeats a byte of the file, since it holds the invite secret.
func ReadDeviceTokenFile(path string) (DeviceToken, error) {
	if !filepath.IsAbs(path) {
		return DeviceToken{}, ErrTokenFilePath
	}
	f, err := localstate.OpenPrivateFile(path)
	if err != nil {
		return DeviceToken{}, fmt.Errorf("the device token file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, machine.MaxToken+1))
	if err != nil {
		return DeviceToken{}, fmt.Errorf("the device token file could not be read: %w", err)
	}
	if len(raw) > machine.MaxToken {
		return DeviceToken{}, ErrTokenFileSize
	}
	return DecodeDeviceToken(string(raw))
}
