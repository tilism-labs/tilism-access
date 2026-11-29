package join

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// WriteTokenFile creates the file at path, which must be absolute, at mode 0600 with the token's line, only when nothing is
// at path: a file or a link there is refused with an error that [errors.Is] matches with [fs.ErrExist]. It writes no
// temporary file, because a second name would hold the secret. The caller forgets token ([DeviceToken.Forget]) once this
// returns.
func WriteTokenFile(path string, token DeviceToken) error {
	if !filepath.IsAbs(path) {
		return errors.New("join: the token file's path is not an absolute path")
	}
	line, err := token.Encode()
	if err != nil {
		return fmt.Errorf("join: the token file: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // G304: the path that the app names for its own file, held to an absolute path above
	if err != nil {
		return fmt.Errorf("join: the token file %s: %w", path, err)
	}
	_, err = io.WriteString(f, line+"\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("join: the token file %s was made and could not be written whole: %w", path, err)
	}
	return nil
}
