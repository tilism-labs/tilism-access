package keys

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer"
)

const askpassFile = "askpass"

// askpassScript answers only ssh-keygen's question for a passphrase, with the next line of file descriptor 3, never the
// environment or the argument list. The passphrase must never go to a FIDO2 key as a PIN, which would use up its
// retries.
const askpassScript = "#!/bin/sh\n" +
	"case $1 in *passphrase*) ;; *) exit 1 ;; esac\n" +
	"IFS= read -r pass <&3 || exit 1\n" +
	"printf '%s\\n' \"$pass\"\n"

// withPassphrase sets cmd, an ssh-keygen, to take its passphrase from a pipe on file descriptor 3 through an askpass
// program in dir, which only this process can write. done closes the read end, and runs after cmd has.
func withPassphrase(cmd *exec.Cmd, dir, passphrase string) (env []string, done func(), err error) {
	script := filepath.Join(dir, askpassFile)
	f, err := os.OpenFile(script, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // G302, G304: an executable of our own, new, in a private directory
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	_, err = f.WriteString(askpassScript)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	// The pipe holds 64 KiB, so these writes do not wait for a reader.
	_, err = fmt.Fprintf(w, "%[1]s\n%[1]s\n", passphrase)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = r.Close()
		return nil, nil, fmt.Errorf("keys: %w", err)
	}
	cmd.ExtraFiles = []*os.File{r}
	return []string{"SSH_ASKPASS=" + script, "SSH_ASKPASS_REQUIRE=force"}, func() { _ = r.Close() }, nil
}

var errNotEncrypted = errors.New("the file does not ask for a passphrase")

// mustBeEncrypted says whether a handle of kind has to ask for a passphrase. A key file always does, because the signer
// loads a plain file without asking and its key would then be an admin key in the clear.
func mustBeEncrypted(kind string, hasPassphrase bool) bool {
	return kind == signer.KindFile || hasPassphrase
}

// requireEncrypted refuses a handle file that holds its key without a passphrase, wrapping [errNotEncrypted], and a file
// that cannot be read with the read error. ssh-keygen takes a failed askpass for an empty passphrase and writes the key
// in the clear with a success status, so the handle is read back before it is kept.
func requireEncrypted(handle string) error {
	raw, err := os.ReadFile(handle) //nolint:gosec // G304: a handle in the owner state directory, or the file ssh-keygen just made in a private one
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	return requireEncryptedBytes(raw)
}

func requireEncryptedBytes(raw []byte) error {
	if _, err := ssh.ParseRawPrivateKey(raw); !errors.As(err, new(*ssh.PassphraseMissingError)) {
		return errNotEncrypted
	}
	return nil
}
