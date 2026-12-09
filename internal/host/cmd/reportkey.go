//go:build unix

package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/report"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// reportKeyName is the report key in Etc: tilism's own host key, which signs every report and is not sshd's. Only root
// reads it, and sync never sees Etc.
const reportKeyName = "host_key"

const maxKeyFile = 4 << 10

// errReportKey is a report key file that is there and cannot be used. It is never replaced by a new key, since the
// coordinator verifies reports under the one that the owner enrolled.
var errReportKey = errors.New("the report key is not an unencrypted OpenSSH private key of its type that only root can replace")

// loadReportKey reads the report key from etc, a directory that only root can replace. A key that is not there is
// fs.ErrNotExist.
func loadReportKey(etc string) (ssh.Signer, error) {
	path := filepath.Join(etc, reportKeyName)
	if why := rootowned.Problem(path); why != "" {
		return nil, fmt.Errorf("%w: %s", errReportKey, why)
	}
	f, err := regfile.OpenNoFollow(regfile.FS(etc), reportKeyName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReportKey, err)
	}
	// A key that others may read is refused as sshd refuses such a host key: whoever read it can sign this host's reports.
	if fi, err := f.Stat(); err != nil || fi.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: it is not mode 0600", errReportKey)
	}
	b, err := regfile.Read(f, path, maxKeyFile+1)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReportKey, err)
	}
	raw, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReportKey, err)
	}
	s, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errReportKey, err)
	}
	if !names.ReportKey.Allows(s.PublicKey()) {
		return nil, fmt.Errorf("%w: it is a %s key, not %s", errReportKey, s.PublicKey().Type(), names.ReportKey.Wanted())
	}
	return s, nil
}

// reportKey is the report key, made at 0600 in etc when there is none. etc is made at 0755 when it is not there, since
// install may not have made it.
func reportKey(etc string, run Runner) (ssh.Signer, error) {
	s, err := loadReportKey(etc)
	if !errors.Is(err, fs.ErrNotExist) {
		return s, err
	}
	if err := run.Mkdir(etc, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("make %s: %w", etc, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	if err := run.WriteFile(filepath.Join(etc, reportKeyName), pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, fmt.Errorf("write the report key: %w", err)
	}
	return ssh.NewSignerFromKey(key)
}

func seal(key ssh.Signer) report.Seal {
	return func(namespace string, payload []byte) ([]byte, error) { return sshsig.Sign(key, namespace, payload) }
}

func keyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
