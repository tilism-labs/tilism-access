package join

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

const tokenWord = "tlmaccess-join-v2" //nolint:gosec // G101: the name of the token's format, which holds no credential

// tokenFamily is what every version of the join token starts with, so that a token of another version is refused by
// name and not as junk.
const tokenFamily = "tlmaccess-join-"

// ErrMalformedToken is text that is not a join token. Its message repeats nothing of the text, because the text may hold the
// invite secret.
var ErrMalformedToken = errors.New("that is not a join token. Ask the owner who made it for a new one")

var ErrTokenVersion = errors.New("that join token was made by another version of Tilism Access. Ask the owner for a token that this version reads")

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
type Token struct{ tokenBody }

// DecodeToken reads text as the 10 words of a `tlmaccess-join-v2` token, split at any white space, and refuses text over
// [agentdoc.MaxToken] bytes before it is split. Any other first word that starts with "tlmaccess-join-", a v1 token's
// included, is [ErrTokenVersion], and any other text, a word not in its encoder's spelling included, is
// [ErrMalformedToken]. No refusal repeats a word of the text, since it may hold the secret.
func DecodeToken(text string) (Token, error) {
	b, err := readTokenBody(joinToken, text)
	if err != nil {
		return Token{}, err
	}
	return Token{tokenBody: b}, nil
}

var joinToken = agentdoc.TokenKind{Word: tokenWord, Family: tokenFamily, Malformed: ErrMalformedToken, OtherVersion: ErrTokenVersion}

// tokenBody is what the join token and the device token both carry. [agentdoc.TokenKind.Read] is its only reader and
// [agentdoc.TokenWords.Text] its only writer, so that the 2 can't drift in a word's rule.
type tokenBody struct {
	name       string // AGENT or LABEL, which the machine shows and nothing trusts
	acct       keys.Account
	inviteID   string
	inviteHash [sha256.Size]byte
	secret     *secret
	version    uint64
	hash       string
}

// readTokenBody reads text as a token of kind k. It holds the secret only on success.
func readTokenBody(k agentdoc.TokenKind, text string) (tokenBody, error) {
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	w, err := k.Read(text, &seed)
	if err != nil {
		return tokenBody{}, err
	}
	return tokenBody{
		name: w.Name, acct: keys.Account{Tenant: w.Tenant, URL: w.URL, Pin: w.Pin}, inviteID: w.InviteID,
		inviteHash: w.InviteHash, secret: newSecret(seed[:]), version: w.Version, hash: w.Hash,
	}, nil
}

// encode is the text of a token that opens with word. It fails with [ErrForgotten] once the secret is cleared.
func (b tokenBody) encode(word string) (string, error) {
	seed, err := b.secret.get()
	if err != nil {
		return "", err
	}
	return agentdoc.TokenWords{
		Name: b.name, Tenant: b.acct.Tenant, URL: b.acct.URL, Pin: b.acct.Pin, InviteID: b.inviteID,
		InviteHash: b.inviteHash, Version: b.version, Hash: b.hash,
	}.Text(word, seed), nil
}

// Encode is the text of the token. It fails with [ErrForgotten] once the secret is cleared.
func (t Token) Encode() (string, error) { return t.encode(tokenWord) }

// Agent is the name that the owner gave the invite. The machine shows it and nothing trusts it.
func (t Token) Agent() string { return t.name }

// InviteHash is the SHA-256 of the invite's bytes that the admin key signed, which the machine holds the invite that it
// fetches to.
func (t Token) InviteHash() [sha256.Size]byte { return t.inviteHash }

func (t Token) Account() keys.Account { return t.acct }

func (t Token) InviteID() string { return t.inviteID }

// Anchor is the version and hash of the head that the inviting device had verified, which the machine trusts first. The
// owner carries it by hand, so the coordination service never chooses it.
func (t Token) Anchor() (version uint64, hash string) { return t.version, t.hash }

// Forget clears the secret of the token and of every copy of it.
func (t Token) Forget() { t.secret.forget() }

// Format prints the token without its secret, in every verb.
func (t Token) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, tokenWord+" "+t.name+" "+t.acct.Tenant+" (secret not shown)")
}

// inviteSigner is the invite key of either token, made from the secret for 1 use, so that a cleared secret signs nothing.
func (t tokenBody) inviteSigner() (ssh.Signer, error) {
	seed, err := t.secret.get()
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}
