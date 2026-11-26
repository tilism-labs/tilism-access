package join

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// InviteLife is how long an invite lasts from the moment the owner's device makes it, well under
// [agentdoc.MaxInviteLife].
const InviteLife = 15 * time.Minute

// The refusals of [Pending.Verify] and [Joined.Match]. None is retried by a caller, because a coordinator that can try
// again can grind.
var (
	ErrExpired       = errors.New("the invite has expired")
	ErrNotThisInvite = errors.New("the coordination service served an invite other than the one this device just made")
	// ErrNoJoin is a stored invite with no join, or with a join that doesn't carry exactly 2 signatures.
	ErrNoJoin = errors.New("the invite has no join with 2 signatures yet")
	// ErrMismatch is a pairing code that is not the one this device computes. The invite secret is cleared with it.
	ErrMismatch = errors.New("that is not the pairing code")
)

// Pending is an invite that this device has made and that is waiting for a join, holding the invite secret in memory only
// until a wrong code or [Pending.Forget] clears it. The zero value holds no secret and refuses every use.
type Pending struct {
	agent    string
	tenant   string
	inviteID string
	doc      []byte
	seal     []byte
	expires  time.Time
	version  uint64
	hash     string
	secret   *secret
}

// NewInvite makes the invite of 1 run for agent in tenant, expiring [InviteLife] after now, and keeps the seed in memory
// only. The invite is sealed to the read keys of head and the token carries its version and hash, so that the joining machine
// has an anchor that the coordination service never chose. head must be a [policydoc.Parsed] that [policydoc.Parse] made.
func NewInvite(rand io.Reader, now time.Time, tenant, agent string, head policydoc.Parsed) (*Pending, error) {
	headDoc := head.Doc()
	if headDoc.Tenant != tenant {
		return nil, errors.New("the head that was verified is another tenant's, so its version can't anchor this invite")
	}
	if now.Unix() <= 0 {
		return nil, errors.New("this device's clock is before 1970, so an invite can't be dated")
	}
	var id [16]byte
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	if _, err := io.ReadFull(rand, id[:]); err != nil {
		return nil, fmt.Errorf("make the invite ID: %w", err)
	}
	if _, err := io.ReadFull(rand, seed[:]); err != nil {
		return nil, fmt.Errorf("make the invite key: %w", err)
	}
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		return nil, fmt.Errorf("make the invite key: %w", err)
	}
	ts := uint64(now.Unix()) //nolint:gosec // G115: the check above holds the clock after 1970
	inv := agentdoc.Invite{
		Agent: agent, Expires: ts + uint64(InviteLife/time.Second), InviteID: hex.EncodeToString(id[:]),
		InviteKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Tenant: tenant, TS: ts,
	}
	doc, seal, err := sealed(inv, headDoc, agentdoc.SealInvite, agentdoc.DecodeInvite)
	if err != nil {
		return nil, err
	}
	return &Pending{
		agent: agent, tenant: tenant, inviteID: inv.InviteID, doc: doc, seal: seal, expires: now.Truncate(time.Second).Add(InviteLife),
		version: headDoc.Version, hash: head.Hash(), secret: newSecret(seed[:]),
	}, nil
}

// sealed seals inv to the read keys of head with seal and returns the canonical bytes of the invite with the commits that seal
// set, which are what an admin key signs, and the seal's bytes. No reveal nonce outlives seal.
func sealed[T any](inv T, head policydoc.Doc, seal func(T, policydoc.Doc) (T, []byte, error), decode func([]byte) (T, error)) (doc, sealBytes []byte, err error) {
	inv, sealBytes, err = seal(inv, head)
	if err != nil {
		return nil, nil, fmt.Errorf("seal the invite to the seal keys of your policy: %w", err)
	}
	if doc, err = canon.Encode(inv); err != nil {
		return nil, nil, fmt.Errorf("write the invite: %w", err)
	}
	if _, err := decode(doc); err != nil {
		return nil, nil, fmt.Errorf("the invite that was made is not one that a reader accepts: %w", err)
	}
	return doc, sealBytes, nil
}

// Document is a copy of the invite's canonical bytes, which the device signs.
func (p *Pending) Document() []byte { return bytes.Clone(p.doc) }

// Seal is a copy of the seal of the invite's nonces, which every CreateInvite of the run sends. It holds no nonce in the
// clear.
func (p *Pending) Seal() []byte { return bytes.Clone(p.seal) }

func (p *Pending) Expires() time.Time { return p.expires }

// Token is the join token of this invite for the account acct, which is where the invite is stored. It fails with
// [ErrForgotten] once the secret is cleared, and refuses an account of another tenant or one that [keys.AccountOf] did not
// make, because [DecodeToken] refuses a token whose account is in another spelling. The token shares the secret, so that
// [Pending.Forget] and a wrong code end it too.
func (p *Pending) Token(acct keys.Account) (Token, error) {
	if _, err := p.secret.get(); err != nil {
		return Token{}, err
	}
	if acct.Tenant != p.tenant {
		return Token{}, errors.New("the account is another tenant's than the invite's")
	}
	if made, err := keys.AccountOf(acct.Tenant, acct.URL, acct.Pin); err != nil || made != acct {
		return Token{}, errors.New("the account is not in the spelling that an account token has, so the machine that joins could not read a token for it")
	}
	return Token{tokenBody{
		name: p.agent, acct: acct, inviteID: p.inviteID, inviteHash: sha256.Sum256(p.doc), secret: p.secret, version: p.version,
		hash: p.hash,
	}}, nil
}

// Forget clears the invite secret, so that the invite's token can't be written again. It is safe on a Pending that was
// never made.
func (p *Pending) Forget() {
	if p != nil {
		p.secret.forget()
	}
}

// Format prints the invite without its secret, in every verb.
func (p *Pending) Format(f fmt.State, _ rune) {
	if p == nil {
		_, _ = io.WriteString(f, "no invite")
		return
	}
	_, _ = io.WriteString(f, "invite "+p.inviteID+" for "+p.agent+" (secret not shown)")
}

// Verify checks the invite and join that the coordination service served against admins, the admin keys of the head that
// this device has verified, and returns the join that the owner may be asked a code for. It refuses in this order, and the
// first refusal returns: [ErrExpired], [ErrForgotten] before any signature is checked, [ErrNotThisInvite], an invite that
// [agentdoc.VerifyInvite] refuses, [ErrNoJoin], and a join that [agentdoc.VerifyJoin] refuses. It makes at most 3 signature
// checks.
func (p *Pending) Verify(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, stored *ownerv1.StoredInvite, now time.Time) (*Joined, error) {
	if !now.Before(p.expires) {
		return nil, ErrExpired
	}
	if _, err := p.secret.get(); err != nil {
		return nil, err
	}
	if !bytes.Equal(stored.GetInvite().GetPayload(), p.doc) {
		return nil, ErrNotThisInvite
	}
	verified, err := agentdoc.VerifyInvite(ctx, v, admins, p.tenant, p.doc, stored.GetInvite().GetSig())
	if err != nil {
		return nil, err
	}
	entry := stored.GetJoin()
	if len(entry.GetSigs()) != 2 {
		return nil, ErrNoJoin
	}
	join, err := agentdoc.VerifyJoin(ctx, v, verified, entry.GetObject(), entry.GetSigs())
	if err != nil {
		return nil, err
	}
	key, err := join.PublicKey()
	if err != nil {
		return nil, err
	}
	return &Joined{pending: p, key: key}, nil
}

// Joined is a join that [Pending.Verify] accepted. The zero value refuses every use.
type Joined struct {
	pending *Pending
	key     ssh.PublicKey
}

// Match compares typed, trimmed and upper-cased, in constant time with the pairing code of the key that [Pending.Verify]
// returned. It refuses with [ErrExpired] at or after the invite's expires and [ErrForgotten] when the secret was cleared, and
// any other text is [ErrMismatch], which clears the secret before Match returns so that no second code is ever tried. A match
// returns the only [Matched] that exists.
func (j *Joined) Match(typed string, now time.Time) (Matched, error) {
	if j == nil || j.pending == nil || j.key == nil {
		return Matched{}, ErrNoJoin
	}
	p := j.pending
	if !now.Before(p.expires) {
		return Matched{}, ErrExpired
	}
	seed, err := p.secret.get()
	if err != nil {
		return Matched{}, err
	}
	want, err := agentdoc.PairingCode(seed, j.key)
	if err != nil {
		return Matched{}, err
	}
	got := strings.ToUpper(strings.TrimSpace(typed))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		p.secret.forget()
		return Matched{}, ErrMismatch
	}
	return Matched{agent: p.agent, key: j.key, inviteID: p.inviteID}, nil
}

// Matched is the agent and key that the owner approved by typing the right pairing code. Only [Joined.Match] makes a
// non-zero one, so the publish that adds an agent's key from a join takes this type and refuses the zero value.
type Matched struct {
	agent    string
	key      ssh.PublicKey
	inviteID string
}

func (m Matched) Agent() string { return m.agent }

func (m Matched) Key() ssh.PublicKey { return m.key }

func (m Matched) InviteID() string { return m.inviteID }
