package login

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/certshape"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	// MinLife and MaxLife bound how long a login lasts. A helper refuses a login certificate that ends more than 12 hours after
	// its valid_after, and an hour is the shortest because a touch is asked for each certificate.
	MinLife = time.Hour
	MaxLife = 12 * time.Hour
	// MaxPrincipals is the most principals that OpenSSH accepts in a certificate.
	MaxPrincipals = 256

	// maxSerialDraws is how many times [newSerial] reads again for a serial of 0. A source of randomness that gives 8 zero
	// bytes twice in a row is broken, and an endless loop would hide it.
	maxSerialDraws = 4
)

var (
	// ErrInvalid is a login certificate that the policy does not allow, whether [Build] was asked for it or [Check] was
	// shown it. Its message says which part, and holds no key.
	ErrInvalid  = errors.New("login: not a login certificate that the policy allows")
	ErrNoLogins = errors.New("login: the published policy gives you no login, so there is nothing to sign")
	// ErrTooManyLogins is a policy that gives the owner more logins than 1 certificate can name. A certificate with only some
	// of them would break the principals row, so nothing is signed.
	ErrTooManyLogins = errors.New("login: the published policy gives you more logins than OpenSSH takes in 1 certificate, so nothing was signed")
)

// extensions is the extensions of the login certificate: `permit-pty` and no other, which is all that a host's line allows. It
// makes a new map each time, so that no certificate shares one with another.
func extensions() map[string]string { return map[string]string{"permit-pty": ""} }

// CheckLife refuses a lifetime that is not a whole number of hours from 1 to 12. It is the 1 owner of the range, for [Build]
// and for the command.
func CheckLife(life time.Duration) error {
	if life < MinLife || life > MaxLife || life%time.Hour != 0 {
		return fmt.Errorf("%w: a login lasts a whole number of hours from 1 to 12, and %g hours is not that", ErrInvalid, life.Hours())
	}
	return nil
}

// LifeOfHours is n hours of login, held to [CheckLife]. A count too large to be a duration is refused as well, which the
// multiplication would otherwise wrap into a lifetime that passes.
func LifeOfHours(n int) (time.Duration, error) {
	life := time.Duration(min(max(n, 0), 1<<20)) * time.Hour // 2^20 hours is far from the range of a Duration, and over MaxLife
	return life, CheckLife(life)
}

// ownerLogins is [policydoc.OwnerLogins] held to what a certificate can name: at least 1 and at most [MaxPrincipals]. It is
// the 1 place that [Build] and [Check] ask.
func ownerLogins(d policydoc.Doc) ([]string, error) {
	logins := policydoc.OwnerLogins(d)
	switch n := len(logins); {
	case n == 0:
		return nil, ErrNoLogins
	case n > MaxPrincipals:
		return nil, fmt.Errorf("%w: it gives you %d logins and a certificate holds at most %d. Give your grants on fewer servers", ErrTooManyLogins, n, MaxPrincipals)
	}
	return logins, nil
}

// checkHead is what a login certificate needs of the head d at now before anything is made for it: a head that has not ended,
// else [policydoc.ErrExpired], and the principals of [ownerLogins]. [SignAndStore] asks it before it opens a key or makes the
// login key.
func checkHead(d policydoc.Doc, now time.Time) ([]string, error) {
	if now.Unix() >= d.Expires {
		return nil, fmt.Errorf("%w: the policy ended at %s, so nothing was signed", policydoc.ErrExpired, time.Unix(d.Expires, 0).UTC().Format(time.RFC3339))
	}
	return ownerLogins(d)
}

// Servers is how many servers the principals name. A principal is account@server, and an account has no at sign.
func Servers(principals []string) int {
	seen := make(map[string]bool, len(principals))
	for _, p := range principals {
		_, server, _ := strings.Cut(p, "@")
		seen[server] = true
	}
	return len(seen)
}

// Build is the unsigned owner login certificate for key under the verified head d, valid from [certshape.Leeway] before now for
// life or until d ends. It refuses with [ErrInvalid] a life that [CheckLife] refuses, a key that is nil, not of [names.LoginKey]
// or the same as ca, a nil ca and a clock before 1970. No logins or too many are [ErrNoLogins] and [ErrTooManyLogins], and a now
// at or after d.Expires is [policydoc.ErrExpired].
func Build(d policydoc.Doc, key, ca ssh.PublicKey, now time.Time, life time.Duration) (*ssh.Certificate, error) {
	if err := CheckLife(life); err != nil {
		return nil, err
	}
	switch {
	case key == nil || ca == nil:
		return nil, fmt.Errorf("%w: it needs a key and the key that signs it", ErrInvalid)
	case !names.LoginKey.Allows(key):
		return nil, fmt.Errorf("%w: the login key is %s, and it must be %s", ErrInvalid, key.Type(), names.LoginKey.Wanted())
	case bytes.Equal(key.Marshal(), ca.Marshal()):
		return nil, fmt.Errorf("%w: the login key is the key that signs it", ErrInvalid)
	}
	validAfter := now.Add(-certshape.Leeway).Unix()
	if validAfter < 0 {
		return nil, fmt.Errorf("%w: the clock is before 1970", ErrInvalid)
	}
	logins, err := checkHead(d, now)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial(rand.Reader)
	if err != nil {
		return nil, err
	}
	validBefore := min(d.Expires, validAfter+int64(life/time.Second))
	return &ssh.Certificate{
		Key:             key,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           policydoc.OwnerLoginKeyID,
		ValidPrincipals: logins,
		ValidAfter:      uint64(validAfter),
		ValidBefore:     uint64(validBefore), //nolint:gosec // G115: now is before d.Expires and validAfter is not negative, so validBefore is positive
		Permissions:     ssh.Permissions{Extensions: extensions()},
	}, nil
}

// newSerial reads 8 bytes of r as a serial, and reads again while they are all 0, because a KRL cannot name serial 0 and a
// certificate with it could not be revoked by its serial. It gives up after [maxSerialDraws] reads.
func newSerial(r io.Reader) (uint64, error) {
	var b [8]byte
	for range maxSerialDraws {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, fmt.Errorf("login: a serial for the certificate: %w", err)
		}
		if serial := binary.BigEndian.Uint64(b[:]); serial != 0 {
			return serial, nil
		}
	}
	return 0, errors.New("login: the source of randomness gave a serial of 0 every time")
}
