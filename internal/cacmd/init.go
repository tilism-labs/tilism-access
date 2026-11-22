package cacmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/cakey"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/followerstore"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const maxAnchor = 64 << 10

// Keys is the public half of the CA's 2 keys, each as an authorized_keys key line with no comment: the CA key is the
// policy's routine_ca, and the relay key is ca_host.relay_key.
type Keys struct {
	CA    string `json:"ca"`
	Relay string `json:"relay"`
}

// String is what [Init] prints and [ParseKeys] reads: the CA key line, and then the relay key line.
func (k Keys) String() string { return k.CA + "\n" + k.Relay + "\n" }

// ParseKeys reads the output of --init: exactly 2 key lines that [names.KeyLine] accepts, of 2 different keys. It refuses
// any other output, so that a child that printed nothing is never read as success.
func ParseKeys(out []byte) (Keys, error) {
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != 2 {
		return Keys{}, fmt.Errorf("cacmd: --init printed %d lines, and it prints the CA key line and the relay key line", len(lines))
	}
	var parsed [2]ssh.PublicKey
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return Keys{}, fmt.Errorf("cacmd: --init line %d: %w", i+1, err)
		}
		parsed[i] = k
	}
	if bytes.Equal(parsed[0].Marshal(), parsed[1].Marshal()) {
		return Keys{}, fmt.Errorf("%w: --init printed 1 key as the CA key and the relay key", ErrConfig)
	}
	return Keys{CA: lines[0], Relay: lines[1]}, nil
}

// ReadAnchor reads the owner's anchor from r, 1 JSON object and nothing after it, of at most [maxAnchor] bytes. It judges
// only the shape: [Init] holds the anchor to [policydoc.CheckAnchor].
func ReadAnchor(r io.Reader) (policydoc.Anchor, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxAnchor+1))
	if err != nil {
		return policydoc.Anchor{}, fmt.Errorf("anchor: %w", err)
	}
	if len(raw) > maxAnchor {
		return policydoc.Anchor{}, fmt.Errorf("anchor: over %d bytes", maxAnchor)
	}
	var a policydoc.Anchor
	if err := localstate.DecodeJSON(raw, &a); err != nil {
		return policydoc.Anchor{}, fmt.Errorf("anchor: %w", err)
	}
	return a, nil
}

// Init writes the owner's anchor into the state directory as the CA user, makes the CA key and the relay key that are not there
// yet, and returns their public lines. A key that is already there is kept, and a CA key file that is there under the other
// custody is a refusal. The anchor goes first, so that a stale anchor ([policydoc.ErrChain]) leaves no new key behind.
func Init(ctx context.Context, cfg Config, anchor policydoc.Anchor, opts Options) (Keys, error) {
	uid := os.Geteuid()
	if err := checkDir(cfg.StateDir, uid); err != nil {
		return Keys{}, fmt.Errorf("state_dir: %w", err)
	}
	if err := policydoc.CheckAnchor(anchor); err != nil {
		return Keys{}, err
	}
	if err := followerstore.New(filepath.Join(cfg.StateDir, headName)).WriteAnchor(ctx, anchor); err != nil {
		return Keys{}, err
	}
	caKey, closeKey, err := openCAKey(ctx, cfg, opts.Chip, uid, true)
	if err != nil {
		return Keys{}, err
	}
	if closeKey != nil {
		defer func() { _ = closeKey() }()
	}
	relayKey, err := cakey.LoadFile(cfg.RelayKeyFile, uid)
	if errors.Is(err, fs.ErrNotExist) {
		relayKey, err = cakey.CreateFile(cfg.RelayKeyFile)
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
