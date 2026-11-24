package join

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// deviceTokenWord opens every device token and names the version of its format.
const deviceTokenWord = "tlmaccess-device-v1"

// deviceTokenFamily is what every version of the device token starts with, so that a token of another version is refused
// by name and not as junk.
const deviceTokenFamily = "tlmaccess-device-"

const deviceTokenWords = 10

// ErrMalformedDeviceToken is text that is not a device token in its 1 spelling, a join token included. Its message repeats
// nothing of the text, because the text may hold the invite secret.
var ErrMalformedDeviceToken = errors.New("that is not a device token. Make a new device invite on one of your devices and give its token")

var ErrDeviceTokenVersion = errors.New("that device token was made by another version of tilism. Make a device invite with a version that this one reads")

var deviceToken = tokenKind{
	word: deviceTokenWord, family: deviceTokenFamily, words: deviceTokenWords,
	malformed: ErrMalformedDeviceToken, otherVersion: ErrDeviceTokenVersion,
}

// DeviceToken is the device token, which the owner carries by hand from the inviting device to a new owner device. It
// holds the invite secret, a bearer secret until the invite expires, and prints no secret in any verb.
type DeviceToken struct {
	label      string
	acct       keys.Account
	inviteID   string
	inviteHash [sha256.Size]byte
	secret     *secret
	version    uint64
	hash       string
}

// DecodeDeviceToken reads text as a device token of 10 words split at any white space, by the steps that [DecodeToken]
// reads a join token by. Text over [machine.MaxToken] bytes is refused before it is split, another first word that
// starts with "tlmaccess-device-" is [ErrDeviceTokenVersion], and any other text is [ErrMalformedDeviceToken]. No
// refusal repeats a word of the text, since it may hold the secret.
func DecodeDeviceToken(text string) (DeviceToken, error) {
	f, err := deviceToken.split(text)
	if err != nil {
		return DeviceToken{}, err
	}
	t, ok := deviceTokenOf(f)
	if !ok {
		return DeviceToken{}, ErrMalformedDeviceToken
	}
	if err := deviceToken.spelled(f, t.Encode, t.Forget); err != nil {
		return DeviceToken{}, err
	}
	return t, nil
}

func deviceTokenOf(f []string) (DeviceToken, bool) {
	acct, err := keys.AccountOf(f[2], f[3], f[4])
	if err != nil {
		return DeviceToken{}, false
	}
	version, ok := versionWord(f[8])
	if !ok || !names.ValidAccount(f[1]) || !names.ValidHex16(f[5]) || !names.ValidHex32(f[6]) || !names.ValidPreviousHash(f[9]) {
		return DeviceToken{}, false
	}
	t := DeviceToken{label: f[1], acct: acct, inviteID: f[5], version: version, hash: f[9]}
	if _, err := hex.Decode(t.inviteHash[:], []byte(f[6])); err != nil {
		return DeviceToken{}, false
	}
	if t.secret, ok = secretWord(f[7]); !ok {
		return DeviceToken{}, false
	}
	return t, true
}

// Encode is the text of the token, the only writer of the secret. It fails with [ErrForgotten] once the secret is cleared.
func (t DeviceToken) Encode() (string, error) {
	seed, err := t.secret.get()
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		deviceTokenWord, t.label, t.acct.Tenant, t.acct.URL, t.acct.Pin, t.inviteID, hex.EncodeToString(t.inviteHash[:]),
		hex.EncodeToString(seed), strconv.FormatUint(t.version, 10), t.hash,
	}, " "), nil
}

// Label is the invite's label, which the new device shows and nothing trusts.
func (t DeviceToken) Label() string { return t.label }

func (t DeviceToken) Account() keys.Account { return t.acct }

func (t DeviceToken) InviteID() string { return t.inviteID }

// InviteHash is the SHA-256 of the device invite's bytes, which the new device holds the invite that it fetches to.
func (t DeviceToken) InviteHash() [sha256.Size]byte { return t.inviteHash }

// Anchor is the version and hash of the head that the inviting device verified, which the new device trusts first. The
// owner carries it by hand, so the coordination service never chooses it.
func (t DeviceToken) Anchor() (version uint64, hash string) { return t.version, t.hash }

// AnchorCheck is the 32 lower-case hexadecimal digits that the inviting device shows beside TENANT and VERSION while the
// invite waits, computed from the token's own INVITE_HASH and HASH and checked against nothing else. It fails only for a
// zero DeviceToken.
func (t DeviceToken) AnchorCheck() (string, error) { return agentdoc.AnchorCheck(t.inviteHash, t.hash) }

// Forget clears the secret of the token and of every copy of it.
func (t DeviceToken) Forget() { t.secret.forget() }

// Format prints the token without its secret, in every verb, so that %v, %+v, %#v and a log line never print it.
func (t DeviceToken) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, deviceTokenWord+" "+t.label+" "+t.acct.Tenant+" (secret not shown)")
}
