package cacmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const maxKeyFiles = 16 << 10

// Keys is the public half of the CA's 2 keys, each as an authorized_keys key line with no comment: the CA key is the
// policy's routine_ca, and the relay key is ca_host.relay_key.
type Keys struct {
	CA    string `json:"ca"`
	Relay string `json:"relay"`
}

// String is what [Init] and [MakeKeys] print and [ParseKeys] reads: the CA key line, and then the relay key line.
func (k Keys) String() string { return k.CA + "\n" + k.Relay + "\n" }

// ParseKeys reads the output of --init or --keys: exactly 2 key lines that [names.KeyLine] accepts, of 2 different keys. It
// refuses any other output, so that a child that printed nothing is never read as success.
func ParseKeys(out []byte) (Keys, error) {
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 2 {
		return Keys{}, fmt.Errorf("cacmd: the CA printed %d lines, and it prints the CA key line and the relay key line", len(lines))
	}
	var parsed [2]ssh.PublicKey
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return Keys{}, fmt.Errorf("cacmd: line %d: %w", i+1, err)
		}
		parsed[i] = k
	}
	if bytes.Equal(parsed[0].Marshal(), parsed[1].Marshal()) {
		return Keys{}, fmt.Errorf("%w: the CA printed 1 key as the CA key and the relay key", ErrConfig)
	}
	return Keys{CA: lines[0], Relay: lines[1]}, nil
}

// ReadKeyFiles reads the [KeyFiles] that --keys takes on its standard input: 1 JSON object and nothing after it, of at
// most [maxKeyFiles] bytes.
func ReadKeyFiles(r io.Reader) (KeyFiles, error) {
	var f KeyFiles
	return f, readJSON(r, "key files", maxKeyFiles, &f)
}

// readJSON reads the 1 JSON object of r into v, refusing more than limit bytes, an unknown field and anything after the
// object.
func readJSON(r io.Reader, what string, limit int64, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if int64(len(raw)) > limit {
		return fmt.Errorf("%s: over %d bytes", what, limit)
	}
	if err := localstate.DecodeJSON(raw, v); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// MakeKeys is the run of --keys as the CA user: it makes the CA key under f's custody and the relay key, each only when its
// file is not there, and returns their public lines. A key that is there is kept, and a CA key file that is there under the
// other custody is a refusal.
func MakeKeys(ctx context.Context, f KeyFiles, opts Options) (Keys, error) {
	if err := f.Validate(); err != nil {
		return Keys{}, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if err := checkDir(f.StateDir, os.Geteuid()); err != nil {
		return Keys{}, fmt.Errorf("state_dir: %w", err)
	}
	return openKeys(ctx, f, opts, true)
}

// Init is the CA user's step of a start, run inside apply's sandbox with no network: it gives the state directory the seed
// of its anchor when it holds no record yet, and returns the public lines of the 2 keys that are there. Init makes no key,
// so a key that is gone is a refusal.
func Init(ctx context.Context, cfg Config, seed Seed, opts Options) (Keys, error) {
	if cfg.Hosted {
		return Keys{}, fmt.Errorf("%w: the hosted CA has no seed, because each tenant's anchor comes from its bind job", ErrConfig)
	}
	files := cfg.KeyFiles()
	if err := checkDir(files.StateDir, os.Geteuid()); err != nil {
		return Keys{}, fmt.Errorf("state_dir: %w", err)
	}
	if err := seedState(ctx, files.StateDir, seed); err != nil {
		return Keys{}, err
	}
	return openKeys(ctx, files, opts, false)
}

// openKeys opens the CA key and the relay key of f, making each that is not there when create is set, and returns their
// public lines once it has checked that they are 2 keys. The caller has judged f's state directory.
func openKeys(ctx context.Context, f KeyFiles, opts Options, create bool) (Keys, error) {
	uid := os.Geteuid()
	caKey, closeKey, err := openCAKey(ctx, f.Custody, f.CAKeyFile, opts.Chip, uid, create)
	if err != nil {
		return Keys{}, err
	}
	if closeKey != nil {
		defer func() { _ = closeKey() }()
	}
	relayKey, err := cakey.LoadFile(f.RelayKeyFile, uid, names.RelayKey)
	if create && errors.Is(err, fs.ErrNotExist) {
		relayKey, err = cakey.CreateFile(f.RelayKeyFile)
	}
	if err != nil {
		return Keys{}, fmt.Errorf("relay_key_file: %w", err)
	}
	if err := checkDistinct(caKey, relayKey); err != nil {
		return Keys{}, err
	}
	return Keys{CA: keyLine(caKey.PublicKey()), Relay: keyLine(relayKey.PublicKey())}, nil
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
