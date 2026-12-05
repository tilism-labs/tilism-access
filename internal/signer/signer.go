// Package signer turns an admin-key description into an [ssh.Signer]: a software key file, an external helper command,
// or an sk key that a private ssh-agent signs with. A signer verifies no signature itself, and the pin that Load checks
// is the only check of the key.
package signer

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// KindExecLegacy is what state files written before the exec signer was general say, and it loads as KindExec.
const (
	KindFile       = "file"
	KindExec       = "exec"
	KindExecLegacy = "se"
	KindSK         = "sk"
)

// Config describes an admin key. The JSON form is what the state file stores.
type Config struct {
	Kind string `json:"kind"`
	// Path is the private key file of kind "file", in OpenSSH's format and encrypted or not, and the key handle file of kind "sk" (its .pub sits beside it).
	Path string `json:"path,omitempty"`
	// Provider is the SecurityKeyProvider library of kind "sk". Empty means OpenSSH's built-in USB/HID provider.
	Provider string `json:"provider,omitempty"`
	// BinDir is the directory of an OpenSSH with FIDO support (ssh-agent and ssh-add) for kind "sk". Empty means PATH.
	BinDir string `json:"bin_dir,omitempty"`
	// Cmd is the helper command prefix of kind "exec", already split: ["my-signer", "--key", "K"] or
	// ["ssh", "host", "my-signer"]. No shell is involved.
	Cmd []string `json:"cmd,omitempty"`
	// Presence asks the helper for a key that needs a fresh user approval for every signature (--presence).
	Presence bool `json:"presence,omitempty"`
	// Pub is the pinned key of the helper's answer to `pub`, the standard base64 of the uncompressed P-256 point, and Load
	// refuses a helper that answers with another key. When it is empty, Load takes the first answer.
	Pub string `json:"pub,omitempty"`
}

// CanBatch reports whether the signer that [Load] makes for c may have a batch, which only an exec helper does. It does
// not say that the helper has the subcommands, and one that has none answers [ErrBatchUnsupported].
func (c Config) CanBatch() bool { return c.IsExecHelper() }

// IsExecHelper is whether the signer that [Load] makes for c is an exec helper. It reads only c, so a caller can decide by
// it before it opens the key, which for a key file asks its passphrase.
func (c Config) IsExecHelper() bool { return c.Kind == KindExec || c.Kind == KindExecLegacy }

// Asking is the line that the owner reads before the signer of c signs what. An sk key waits for a touch and an exec
// helper may approve by Touch ID or a third-party prompt, so the line names no method.
func (c Config) Asking(what string) string {
	line := "Signing " + what + "."
	switch {
	case c.Kind == KindSK:
		return line + " Touch your key."
	case c.CanBatch() && c.Presence:
		return line + " Approve it when your signer asks."
	}
	return line
}

// Errors that a caller tells apart with [errors.Is]. None of their messages holds key material, and what a helper
// printed on stderr only ever appears quoted and cut to 4 KiB.
var (
	ErrHelper = errors.New("signer: helper failed")
	// ErrHelperOutput is a helper whose standard output is not the one line the protocol allows, or is over 64 KiB.
	ErrHelperOutput = errors.New("signer: helper answered with something other than one line of the expected form")
	ErrPinMismatch  = errors.New("signer: the helper's public key is not the pinned one")
	ErrUnpinned     = errors.New("signer: the storage of an exec key can only be asked once its key is pinned")
	// ErrPlainSSHSIG is a request to sign an SSHSIG preimage without its message, which the exec protocol forbids.
	ErrPlainSSHSIG = errors.New("signer: refusing to sign an SSHSIG preimage without its message")
	// ErrOwnerDenied is a helper that answered `denied by the owner`, the owner declining its prompt on purpose, and
	// nothing was signed. It also wraps [ErrHelper], so a caller that does not read this answer fails as on any other
	// helper failure.
	ErrOwnerDenied = errors.New("signer: the owner declined in the helper (denied by the owner)")
)

// Load returns the signer for c, bound to ctx, which must not be used after ctx ends. An exec signer refuses a helper `pub` key other than c.Pub, so a swapped helper
// cannot become a different admin key. Under a ctx from [WithCallbacks], Load takes only an exec config whose command names no program ([CheckCallbackConfig]), and others
// are [ErrCallbackOnly].
func Load(ctx context.Context, c Config) (ssh.Signer, error) { return LoadAsking(ctx, c, nil) }

// Ask answers a question for the passphrase of a key file, after showing prompt. [LoadAsking] zeroes what it returns once the
// key is parsed.
type Ask func(ctx context.Context, prompt string) ([]byte, error)

// LoadAsking is [Load] with ask in place of the terminal and the SSH_ASKPASS program for the passphrase of an encrypted key
// file. ask is called once and only for an encrypted key file, and a nil ask is Load's.
func LoadAsking(ctx context.Context, c Config, ask Ask) (ssh.Signer, error) {
	if err := CheckCallbackConfig(ctx, c); err != nil {
		return nil, err
	}
	if ask == nil {
		ask = askPassphrase
	}
	switch c.Kind {
	case KindFile:
		return loadFile(ctx, c, ask)
	case KindExec, KindExecLegacy:
		s, err := loadExec(ctx, c)
		if err != nil {
			return nil, err
		}
		return s, nil
	case KindSK:
		return loadSK(ctx, c)
	}
	return nil, fmt.Errorf("signer: unknown kind %q", c.Kind)
}

// The storage values say how a key is held. `recovery` and `device` say what a key is for and whose it is, so a helper
// cannot declare them and the CLI chooses them.
const (
	StorageSoftware = "software"
	StorageSK       = "sk"
	StorageSE       = "se"
)

func validStorage(s string) bool {
	switch s {
	case StorageSoftware, StorageSK, StorageSE:
		return true
	}
	return false
}

// Storage returns how the key that c describes is held: [StorageSoftware] for a key file, [StorageSK] for an sk key,
// and for an exec key what its helper declares to `pub`. An unpinned exec config is [ErrUnpinned], because its `pub`
// could answer another key than the one Load takes.
func Storage(ctx context.Context, c Config) (string, error) {
	if err := CheckCallbackConfig(ctx, c); err != nil {
		return "", err
	}
	switch c.Kind {
	case KindFile:
		return StorageSoftware, nil
	case KindExec, KindExecLegacy:
		if c.Pub == "" {
			return "", ErrUnpinned
		}
		s, err := loadExec(ctx, c)
		if err != nil {
			return "", err
		}
		return s.storage, nil
	case KindSK:
		return StorageSK, nil
	}
	return "", fmt.Errorf("signer: unknown kind %q", c.Kind)
}
