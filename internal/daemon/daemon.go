// Package daemon holds what the long-running tilism processes do alike when they start: take the lock of their state
// directory, read a config file that names no key twice, and open the OpenSSH verifier of their signatures.
package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/flock"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

var ErrLocked = errors.New("daemon: another process holds this lock")

type Lock struct{ f *os.File }

func (l *Lock) Close() error { return flock.Release(l.f) }

// TakeLock opens path, creating it with mode 0600, and takes an exclusive flock on it that ends when the returned lock is
// closed or the process ends, so a crash leaves no lock behind. It returns [ErrLocked] when another holder has the lock.
func TakeLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // G304: callers pass a fixed lock name inside their state directory, or a path of the owner's own config with ".lock" added
	if err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = ErrLocked
		}
		return nil, errors.Join(err, f.Close())
	}
	return &Lock{f}, nil
}

// DecodeConfig reads the 1 JSON object that raw holds into v and refuses a key that an object names twice, because
// [encoding/json] reads the last of 2 keys and the owner would believe the first. The caller bounds raw before the call.
func DecodeConfig(raw []byte, v any) error {
	if err := noDuplicateKeys(raw); err != nil {
		return err
	}
	return localstate.DecodeJSON(raw, v)
}

// noDuplicateKeys refuses a JSON text in which an object names a key twice. Names are compared with case folded, as the
// decoder matches fields, so that "Rules" beside "rules" is a duplicate too.
func noDuplicateKeys(raw []byte) error {
	type object struct {
		names   map[string]struct{}
		wantKey bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	open := make([]object, 0, 8)
	startValue := func() {
		if n := len(open); n > 0 && open[n-1].names != nil {
			open[n-1].wantKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				startValue()
				open = append(open, object{names: map[string]struct{}{}, wantKey: true})
			case '[':
				startValue()
				open = append(open, object{})
			default:
				open = open[:len(open)-1]
			}
		case string:
			if n := len(open); n > 0 && open[n-1].names != nil && open[n-1].wantKey {
				name := strings.ToLower(strings.ToUpper(v))
				if _, dup := open[n-1].names[name]; dup {
					return fmt.Errorf("the key %q is there twice", v)
				}
				open[n-1].names[name] = struct{}{}
				open[n-1].wantKey = false
				continue
			}
			startValue()
		default:
			startValue()
		}
	}
}

// OpenVerifier is the dual verifier of signatures over the ssh-keygen that the PATH names. scratch is its working
// directory, which it makes 0700 and which must lie in a directory that the process's user owns.
func OpenVerifier(ctx context.Context, scratch string) (*sshsig.OpenSSHVerifier, error) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err == nil {
		keygen, err = filepath.Abs(keygen)
	}
	if err != nil {
		return nil, fmt.Errorf("daemon: this process needs ssh-keygen to check signatures: %w", err)
	}
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	return sshsig.NewOpenSSHVerifier(ctx, keygen, scratch)
}
