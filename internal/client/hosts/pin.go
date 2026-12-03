package hosts

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
)

// The refusals of [Hosts.Decide]. Each wrapped text names the host through quote and holds no key material beyond a
// fingerprint.
var (
	// ErrNotEd25519 is a probe that read no key, or a key of another type than ssh-ed25519, which is the only type that
	// tilism pins.
	ErrNotEd25519 = errors.New("hosts: the host key is not an ssh-ed25519 key")
	// ErrHeldByOther is a key that another host's record holds, which cloned images share and which no pin may follow.
	ErrHeldByOther = errors.New("hosts: another host holds the same key")
	// ErrFingerprintSpelling is a fingerprint that the owner gave, with --fingerprint or typed at first use, that is not in
	// the spelling "SHA256:" and 43 characters, such as an MD5 one. It is a usage error and says nothing about the host's
	// key, so it is kept apart from [ErrFingerprint].
	ErrFingerprintSpelling = errors.New("hosts: that is not a SHA256 fingerprint, which is written SHA256: and 43 characters, as ssh-keygen -lf prints it")
	ErrFingerprint         = errors.New("hosts: the host's key is not the fingerprint you gave")
	// ErrKeyChanged is a key that is not the one this device pinned for the host. Only a --fingerprint accepts the change.
	ErrKeyChanged = errors.New("hosts: the host's key has changed since this device pinned it")
	// ErrKnownHostsDisagree is a key that the owner's known_hosts has a different entry for. Only a --fingerprint accepts it.
	ErrKnownHostsDisagree = errors.New("hosts: the host's key disagrees with your known_hosts")
	ErrKnownHostsUnset    = errors.New("hosts: the probe did not say what known_hosts holds for the host")
	ErrNoTerminal         = errors.New("hosts: nothing vouches for the host's key, and there is no terminal to ask on")
)

type KnownHosts int

// The zero value is none of these. [Hosts.Decide] refuses it on every path that a matching --fingerprint has not already
// decided, so a probe that forgot to set it fails closed, and a matching fingerprint vouches without it.
const (
	KnownHostsAbsent KnownHosts = iota + 1
	KnownHostsAuthenticated
	KnownHostsDisagrees
)

type Seen struct {
	Key         ssh.PublicKey
	KnownHosts  KnownHosts
	Fingerprint string
	// Code is that Key is the host_pub of a host join's offer, already bound to the code the owner typed, so neither
	// known_hosts nor a fingerprint has a say in its pin.
	Code bool
}

// KeyCommand is the command the owner runs on the server's own terminal to print its host key's fingerprint in the
// spelling that [CheckFingerprint] takes.
const KeyCommand = "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"

// CheckFingerprint refuses a --fingerprint that is not a SHA256 fingerprint in its 1 spelling, and accepts "" as none. The
// command calls it before it probes anything, so that a mistyped fingerprint is reported as one and not as a host whose key
// differs.
func CheckFingerprint(fingerprint string) error {
	if fingerprint != "" && !names.ValidFingerprint(fingerprint) {
		return fmt.Errorf("%w: %s", ErrFingerprintSpelling, quote(fingerprint))
	}
	return nil
}

// Ask asks a person for the fingerprint of the host's key that they read on the server, and returns it as typed, or "" when
// they skip. It is never shown the key that the host presented, because a person who is shown a fingerprint can type it back
// unchecked.
type Ask func() (typed string, err error)

// Decide says how the key that the probe saw is pinned for name, or why it must not be, and writes nothing. It pins a key
// that a host join's code bound as [PinCode], and refuses a key that is not ssh-ed25519, that another host holds, that a
// --fingerprint or known_hosts contradicts, or that replaces this device's pin without a --fingerprint or a code
// ([ErrKeyChanged]). A fingerprint typed at ask pins as [PinFingerprint] by the same check, and a skip pins as
// [PinFirstUse].
func (h Hosts) Decide(name string, seen Seen, ask Ask) (Pin, error) {
	if err := CheckFingerprint(seen.Fingerprint); err != nil {
		return "", err
	}
	at := quote(name)
	if seen.Key == nil || seen.Key.Type() != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("%w: host %s", ErrNotEd25519, at)
	}
	fingerprint := ssh.FingerprintSHA256(seen.Key)
	if err := h.CheckNotHeld(name, seen.Key); err != nil {
		return "", err
	}
	if seen.Code {
		return PinCode, nil
	}
	if seen.Fingerprint != "" {
		return byFingerprint(at, fingerprint, seen.Fingerprint)
	}
	stored, pinned := h[name]
	if pinned && !stored.PinsKey(seen.Key) {
		return "", fmt.Errorf("%w: host %s now presents %s, and --fingerprint accepts the new key", ErrKeyChanged, at, fingerprint)
	}
	switch seen.KnownHosts {
	case KnownHostsAuthenticated:
		return PinKnownHosts, nil
	case KnownHostsDisagrees:
		return "", fmt.Errorf("%w: host %s presented %s, and --fingerprint accepts it", ErrKnownHostsDisagree, at, fingerprint)
	case KnownHostsAbsent:
		if pinned {
			return stored.Pin, nil
		}
		return firstUse(at, fingerprint, ask)
	}
	return "", fmt.Errorf("%w: host %s", ErrKnownHostsUnset, at)
}

// CheckNotHeld refuses with [ErrHeldByOther] a key that a host other than name holds, as its key or its report key, so that
// cloned images never share a pin. A store in which 2 hosts hold 1 key is [ErrInvalid], which the caller must not read as a
// key that nobody holds.
func (h Hosts) CheckNotHeld(name string, key ssh.PublicKey) error {
	holder, held, err := h.Holder(key)
	if err != nil {
		return err
	}
	if held && holder != name {
		return fmt.Errorf("%w: the key of host %s, %s, is held by host %s", ErrHeldByOther, quote(name), ssh.FingerprintSHA256(key), quote(holder))
	}
	return nil
}

// byFingerprint checks given, a fingerprint that the owner gave, against fingerprint, the SHA256 fingerprint of the key that
// the host presented. given must be in the 1 spelling of [CheckFingerprint], so an MD5 or unprefixed base64 one is refused
// and never guessed at, and a match pins as [PinFingerprint].
func byFingerprint(at, fingerprint, given string) (Pin, error) {
	if err := CheckFingerprint(given); err != nil {
		return "", err
	}
	if given != fingerprint {
		return "", fmt.Errorf("%w: host %s presented %s, and you gave %s", ErrFingerprint, at, fingerprint, given)
	}
	return PinFingerprint, nil
}

// firstUse is the 1 place that returns [PinFirstUse], which it does only when the person skips the check. A fingerprint
// they type is held to [byFingerprint].
func firstUse(at, fingerprint string, ask Ask) (Pin, error) {
	if ask == nil {
		return "", fmt.Errorf("%w: host %s presented %s, and --fingerprint or a known_hosts entry vouches for it", ErrNoTerminal, at, fingerprint)
	}
	typed, err := ask()
	switch {
	case err != nil:
		return "", fmt.Errorf("hosts: asking about host %s: %w", at, err)
	case typed == "":
		return PinFirstUse, nil
	}
	return byFingerprint(at, fingerprint, typed)
}

// PinsKey reports whether h's pinned key is key, by wire form. A record whose key does not parse pins nothing, which fails
// closed.
func (h Host) PinsKey(key ssh.PublicKey) bool {
	identity, err := ed25519Identity(h.Key)
	return err == nil && identity == string(key.Marshal())
}
