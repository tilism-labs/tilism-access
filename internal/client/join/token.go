package join

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const tokenWord = "tlmaccess-join-v1" //nolint:gosec // G101: the name of the token's format, which holds no credential

// tokenFamily is what every version of the join token starts with, so that a token of another version is refused by name
// and not as junk.
const tokenFamily = "tlmaccess-join-"

const tokenWords = 9

// ErrMalformedToken is text that is not a join token. Its message repeats nothing of the text, because the text may hold the
// invite secret.
var ErrMalformedToken = errors.New("that is not a join token. Ask the owner who made it for a new one")

var ErrTokenVersion = errors.New("that join token was made by another version of tilism. Ask the owner for a token that this version reads")

// ErrForgotten is an invite secret that has been cleared, by [Token.Forget], [Pending.Forget] or a wrong pairing code, so
// that nothing can be signed or compared with it.
var ErrForgotten = errors.New("the invite secret is gone, so this invite can't be used. Make a new one")

// secret is the seed of an invite key, held by pointer so that 1 clear ends it for every copy of a [Token] or a [Pending].
// Only 2 closures hold the seed, and fmt's reflection can't see what a closure captured, so no verb prints it.
type secret struct {
	open func() ([]byte, error)
	wipe func()
}

func newSecret(seed []byte) *secret {
	var held [ed25519.SeedSize]byte
	live := true
	copy(held[:], seed)
	return &secret{
		open: func() ([]byte, error) {
			if !live {
				return nil, ErrForgotten
			}
			return held[:], nil
		},
		wipe: func() { clear(held[:]); live = false },
	}
}

// get is the seed, or [ErrForgotten] when it was cleared or never made. The slice is the secret's own storage, so a caller
// reads it and keeps no copy.
func (s *secret) get() ([]byte, error) {
	if s == nil {
		return nil, ErrForgotten
	}
	return s.open()
}

func (s *secret) forget() {
	if s != nil {
		s.wipe()
	}
}

// Token is the join token that the owner carries by hand to the joining machine, a bearer secret that works until the
// invite expires, 15 minutes at most. The zero value fails every use with [ErrForgotten], and no verb prints its secret.
type Token struct {
	agent    string
	acct     keys.Account
	inviteID string
	secret   *secret
	version  uint64
	hash     string
}

// DecodeToken reads text as the 9 words of a `tlmaccess-join-v1` token, split at any white space, and refuses text over
// [machine.MaxToken] bytes before it is split. Any other first word that starts with "tlmaccess-join-" is
// [ErrTokenVersion], and any other text, a word not in its encoder's spelling included, is [ErrMalformedToken]. No refusal
// repeats a word of the text, since it may hold the secret.
func DecodeToken(text string) (Token, error) {
	f, err := joinToken.split(text)
	if err != nil {
		return Token{}, err
	}
	t, ok := tokenOf(f)
	if !ok {
		return Token{}, ErrMalformedToken
	}
	if err := joinToken.spelled(f, t.Encode, t.Forget); err != nil {
		return Token{}, err
	}
	return t, nil
}

type tokenKind struct {
	word, family string
	words        int
	malformed    error
	otherVersion error
}

var joinToken = tokenKind{word: tokenWord, family: tokenFamily, words: tokenWords, malformed: ErrMalformedToken, otherVersion: ErrTokenVersion}

// split refuses text over [machine.MaxToken] bytes before it splits it at runs of Unicode white space. A first word of
// another version is k.otherVersion, and text of another count of words or another first word is k.malformed.
func (k tokenKind) split(text string) ([]string, error) {
	if len(text) > machine.MaxToken {
		return nil, fmt.Errorf("%w (it is over %d bytes)", k.malformed, machine.MaxToken)
	}
	f := strings.Fields(text)
	if len(f) > 0 && f[0] != k.word && strings.HasPrefix(f[0], k.family) {
		return nil, k.otherVersion
	}
	if len(f) != k.words || f[0] != k.word {
		return nil, k.malformed
	}
	return f, nil
}

// spelled refuses a token that does not encode back to f, such as one with an upper-case secret or a URL with a trailing
// slash, so that a token has 1 spelling. A refused token is forgotten, so that its secret is cleared.
func (k tokenKind) spelled(f []string, encode func() (string, error), forget func()) error {
	enc, err := encode()
	if err != nil || !slices.Equal(strings.Fields(enc), f) {
		forget()
		return k.malformed
	}
	return nil
}

// tokenOf makes a Token of the words of a token, or reports false for a word that is no part of one. It holds the secret
// only on success.
func tokenOf(f []string) (Token, bool) {
	acct, err := keys.AccountOf(f[2], f[3], f[4])
	if err != nil {
		return Token{}, false
	}
	version, ok := versionWord(f[7])
	if !ok || !names.ValidAccount(f[1]) || !names.ValidHex16(f[5]) || !names.ValidPreviousHash(f[8]) {
		return Token{}, false
	}
	s, ok := secretWord(f[6])
	if !ok {
		return Token{}, false
	}
	return Token{agent: f[1], acct: acct, inviteID: f[5], secret: s, version: version, hash: f[8]}, true
}

// versionWord reads VERSION, the version of a policy head: a decimal integer from 1 to 2^53-1.
func versionWord(w string) (uint64, bool) {
	version, err := strconv.ParseUint(w, 10, 64)
	return version, err == nil && version != 0 && version <= canon.MaxSafeInt
}

func secretWord(w string) (*secret, bool) {
	seed, err := hex.DecodeString(w)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, false
	}
	return newSecret(seed), true
}

// Encode is the text of the token. It fails with [ErrForgotten] once the secret is cleared.
func (t Token) Encode() (string, error) {
	seed, err := t.secret.get()
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		tokenWord, t.agent, t.acct.Tenant, t.acct.URL, t.acct.Pin, t.inviteID, hex.EncodeToString(seed),
		strconv.FormatUint(t.version, 10), t.hash,
	}, " "), nil
}

// Agent is the name that the owner gave the invite. The machine shows it and nothing trusts it.
func (t Token) Agent() string { return t.agent }

func (t Token) Account() keys.Account { return t.acct }

func (t Token) InviteID() string { return t.inviteID }

// Anchor is the version and hash of the head that the inviting device had verified, which the machine trusts first. The
// owner carries it by hand, so the coordination service never chooses it.
func (t Token) Anchor() (version uint64, hash string) { return t.version, t.hash }

// Forget clears the secret of the token and of every copy of it.
func (t Token) Forget() { t.secret.forget() }

// Format prints the token without its secret, in every verb.
func (t Token) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, tokenWord+" "+t.agent+" "+t.acct.Tenant+" (secret not shown)")
}

// inviteSigner is the invite key, made from the secret for 1 use, so that a cleared secret signs nothing.
func (t Token) inviteSigner() (ssh.Signer, error) {
	seed, err := t.secret.get()
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}
