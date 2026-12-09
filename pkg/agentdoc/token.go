package agentdoc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// MaxToken is the most bytes of text that a token is read from, far above the longest token, so that a file that is not
// a token is refused for its size and never split.
const MaxToken = 1 << 10

// tokenWords is the number of words in a token: its first word, then the agent or the label, the account's tenant, URL
// and pin, the invite's ID and hash, the invite secret, and the version and hash of the head that the inviting device had
// verified.
const tokenWords = 10

// TokenKind is 1 kind of token that the owner carries by hand: its first word, what every version of its first word
// starts with, and its 2 refusals. The join token and the device token are read by the same steps, [TokenKind.Read],
// and differ only in these values.
type TokenKind struct {
	Word, Family            string
	Malformed, OtherVersion error
}

// DeviceToken is the device token. Malformed is text that is not a device token in its 1 spelling, a join token
// included, and OtherVersion one that another version of tilism made; neither repeats anything of the text, because the
// text may hold the invite secret.
var DeviceToken = TokenKind{
	Word: "tlmaccess-device-v1", Family: "tlmaccess-device-",
	Malformed:    errors.New("that is not a device token. Make a new device invite on one of your devices and give its token"),
	OtherVersion: errors.New("that device token was made by another version of Tilism Access. Make a device invite with a version that this one reads"),
}

// TokenWords are the words of a token after its first, but the invite secret, which a caller holds apart.
type TokenWords struct {
	Name, Tenant, URL, Pin, InviteID string
	InviteHash                       [sha256.Size]byte
	Version                          uint64
	Hash                             string
}

// TokenAccount is the URL and pin of the account that tenant, url and pin name, in the 1 spelling that
// [readauth.Audience] writes. A tenant that no account has, or a service that no audience can name, is notAnAccount,
// and a refusal repeats no word of its input that the service's own parse did not already repeat.
func TokenAccount(tenant, url, pin string, notAnAccount error) (accountURL, accountPin string, err error) {
	s, err := svc.FromToken(url, pin)
	if err != nil {
		return "", "", fmt.Errorf("the service can't be used: %w", err)
	}
	if _, err := readauth.Audience(tenant, s); err != nil {
		return "", "", notAnAccount
	}
	return s.URL(), s.Pin().String(), nil
}

// Read reads text as a token of kind k in its 1 spelling, and writes its invite secret to seed only when it accepts.
// Text over [MaxToken] bytes is refused before it is split, a first word of another version is k.OtherVersion, and
// other text that is not the 10 words is k.Malformed. No refusal repeats a word of the text, since it may hold the
// secret.
func (k TokenKind) Read(text string, seed *[ed25519.SeedSize]byte) (TokenWords, error) {
	if len(text) > MaxToken {
		return TokenWords{}, fmt.Errorf("%w (it is over %d bytes)", k.Malformed, MaxToken)
	}
	f := strings.Fields(text)
	if len(f) > 0 && f[0] != k.Word && strings.HasPrefix(f[0], k.Family) {
		return TokenWords{}, k.OtherVersion
	}
	if len(f) != tokenWords || f[0] != k.Word {
		return TokenWords{}, k.Malformed
	}
	url, pin, err := TokenAccount(f[2], f[3], f[4], k.Malformed)
	version, okV := strconv.ParseUint(f[8], 10, 64)
	if err != nil || okV != nil || version == 0 || version > canon.MaxSafeInt || !names.ValidAccount(f[1]) ||
		!names.ValidHex16(f[5]) || !names.ValidHex32(f[6]) || !names.ValidPreviousHash(f[9]) || len(f[7]) != 2*len(seed) {
		return TokenWords{}, k.Malformed
	}
	w := TokenWords{Name: f[1], Tenant: f[2], URL: url, Pin: pin, InviteID: f[5], Version: version, Hash: f[9]}
	var held [ed25519.SeedSize]byte
	defer clear(held[:])
	_, errH := hex.Decode(w.InviteHash[:], []byte(f[6]))
	_, errS := hex.Decode(held[:], []byte(f[7]))
	if errH != nil || errS != nil || !slices.Equal(strings.Fields(w.Text(k.Word, held[:])), f) {
		return TokenWords{}, k.Malformed
	}
	*seed = held
	return w, nil
}

// Text is the token with the first word word, the words w and the invite secret seed, in the 1 spelling that
// [TokenKind.Read] reads. It is the only writer of a token's secret.
func (w TokenWords) Text(word string, seed []byte) string {
	return strings.Join([]string{
		word, w.Name, w.Tenant, w.URL, w.Pin, w.InviteID, hex.EncodeToString(w.InviteHash[:]), hex.EncodeToString(seed),
		strconv.FormatUint(w.Version, 10), w.Hash,
	}, " ")
}
