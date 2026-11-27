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

// The refusals of [Want.Verify] and [Expected.Match]. None is retried by a caller, because a coordinator that can try
// again can grind.
var (
	ErrExpired       = errors.New("the invite has expired")
	ErrNotThisInvite = errors.New("the coordination service served another invite than the one that this run approves")
	// ErrNoJoin is a stored invite with no join, or with a join that doesn't carry exactly 2 signatures.
	ErrNoJoin = errors.New("the invite has no join with 2 signatures yet")
	// ErrBadJoin is a served join that does not verify against its verified invite, and it wraps the refusal of
	// [agentdoc.VerifyJoin]. Only an attack or a bug makes one, so after it the approver cancels the invite.
	ErrBadJoin = errors.New("the join that the coordination service served does not verify against its invite")
	// ErrUnsealed is a stored invite that the coordination service served with no seal, or an agent invite with no commits, so
	// that this device has no reveal nonce to open and can't approve it.
	ErrUnsealed = errors.New("the invite has no seal, because a tilism before v0.2 made it or the coordination service dropped it, so this device has no part of it to open and can't approve it")
	// ErrMismatch is a well-formed pairing code that is not the one this device computes, which counts toward the 3 tries. It
	// names no code, so that no code reaches a log.
	ErrMismatch = errors.New("that is not the pairing code")
)

func errOtherFlow(flow agentdoc.Flow) error {
	return fmt.Errorf("the invite is of the flow %q, and this tilism approves only agent invites", flow)
}

// Pending is an invite that this device has made and that is waiting for a join, holding the invite secret in memory only
// until [Pending.Forget] clears it once the token is printed. The zero value holds no secret and refuses every use.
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
// [Pending.Forget] ends it too.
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

// Forget clears the invite secret, so that the invite's token can't be written again. It is safe on a Pending that was never
// made.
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

// Want is the invite that an approver approves: the tenant of this device's head, and the invite_id and the agent name that
// the owner's command named. Doc is the invite's bytes on the device whose run made it ([Pending.Want]), and nil on any other
// run.
type Want struct {
	Tenant, InviteID, Agent string
	Doc                     []byte
}

func (p *Pending) Want() Want {
	return Want{Tenant: p.tenant, InviteID: p.inviteID, Agent: p.agent, Doc: p.doc}
}

// Verify checks the invite and join that the coordination service served for w under admins and returns the join the approver
// may open its seal entry for. Refusals come in order: an invite that fails verification, one that is not w's
// ([ErrNotThisInvite]), then [ErrExpired], [ErrUnsealed], and a bad or absent join ([ErrBadJoin]).
func (w Want) Verify(ctx context.Context, v sigdoc.Verifier, admins []ssh.PublicKey, stored *ownerv1.StoredInvite, now time.Time) (*Joined, error) {
	payload := stored.GetInvite().GetPayload()
	if w.Doc != nil && !bytes.Equal(payload, w.Doc) {
		return nil, ErrNotThisInvite
	}
	verified, err := agentdoc.VerifyInvite(ctx, v, admins, w.Tenant, payload, stored.GetInvite().GetSig())
	if err != nil {
		return nil, err
	}
	if flow := verified.Flow(); flow != agentdoc.FlowAgentInvite {
		return nil, errOtherFlow(flow)
	}
	inv, _ := verified.Invite()
	if inv.InviteID != w.InviteID || inv.Agent != w.Agent {
		return nil, ErrNotThisInvite
	}
	expires := time.Unix(int64(inv.Expires), 0) //nolint:gosec // G115: DecodeInvite holds expires to 2^53-1
	if !now.Before(expires) {
		return nil, ErrExpired
	}
	if len(stored.GetSeal()) == 0 || inv.Commits.Len() == 0 {
		return nil, ErrUnsealed
	}
	entry := stored.GetJoin()
	if len(entry.GetSigs()) != 2 {
		return nil, fmt.Errorf("%w: %w", ErrBadJoin, ErrNoJoin)
	}
	join, err := agentdoc.VerifyJoin(ctx, v, verified, entry.GetObject(), entry.GetSigs())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadJoin, err)
	}
	key, err := join.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadJoin, err)
	}
	return &Joined{
		tenant: inv.Tenant, inviteID: inv.InviteID, agent: inv.Agent, expires: expires,
		verified: verified, join: bytes.Clone(entry.GetObject()), key: key, seal: bytes.Clone(stored.GetSeal()),
	}, nil
}

// Joined is a join that [Want.Verify] accepted. The zero value refuses every use.
type Joined struct {
	tenant, inviteID, agent string
	expires                 time.Time
	verified                agentdoc.VerifiedInvite
	join                    []byte
	key                     ssh.PublicKey
	seal                    []byte
}

func (j *Joined) Expires() time.Time { return j.expires }

func (j *Joined) Invite() agentdoc.VerifiedInvite { return j.verified }

func (j *Joined) Seal() []byte { return bytes.Clone(j.seal) }

func (j *Joined) Document() []byte { return bytes.Clone(j.join) }

// Expect computes, by [agentdoc.InviteCode], the code that the agent shows for the reveal nonce of device, this device's own
// label; the caller clears nonce. The code is never returned, shown or written, only compared by [Expected.Match].
func (j *Joined) Expect(device string, nonce []byte) (*Expected, error) {
	if j == nil || j.key == nil {
		return nil, ErrNoJoin
	}
	//nolint:exhaustive // D-1 (access#764) adds the device invite's branch, and every other flow is refused
	switch flow := j.verified.Flow(); flow {
	case agentdoc.FlowAgentInvite:
		code, err := agentdoc.InviteCode(j.tenant, j.inviteID, device, j.key, nonce)
		if err != nil {
			return nil, err
		}
		return &Expected{joined: j, code: []byte(code)}, nil
	default:
		return nil, errOtherFlow(flow)
	}
}

// Expected is the code that the approver expects for a join, which only [Expected.Match] reads.
type Expected struct {
	joined *Joined
	code   []byte
}

// Match compares typed, the owner's line without its line ending, with the expected code in constant time; a differing code
// is [ErrMismatch], which counts as a miss. Input that is no code is [agentdoc.ErrTypo] and counts for nothing. It refuses
// with [ErrExpired] at or after expires, before reading anything, and with [ErrNoJoin] once [Expected.Forget] has run.
func (e *Expected) Match(typed []byte, now time.Time) (Matched, error) {
	if e == nil || e.joined == nil || e.code == nil {
		return Matched{}, ErrNoJoin
	}
	j := e.joined
	if !now.Before(j.expires) {
		return Matched{}, ErrExpired
	}
	got, err := agentdoc.ReadCode(typed)
	if err != nil {
		return Matched{}, err
	}
	if subtle.ConstantTimeCompare([]byte(got), e.code) != 1 {
		return Matched{}, ErrMismatch
	}
	//nolint:exhaustive // D-1 (access#764) adds the device invite's branch, and every other flow is refused
	switch flow := j.verified.Flow(); flow {
	case agentdoc.FlowAgentInvite:
		return Matched{agent: j.agent, key: j.key, inviteID: j.inviteID}, nil
	default:
		return Matched{}, errOtherFlow(flow)
	}
}

// Forget clears the expected code once the prompt has ended, matched or cancelled, so the code is held no longer than needed.
// [Expected.Match] then refuses with [ErrNoJoin], which counts as no miss.
func (e *Expected) Forget() {
	if e != nil {
		clear(e.code)
		e.code = nil
	}
}

// Format prints that a code is expected, and never the code, in every verb.
func (e *Expected) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "the expected pairing code (not shown)")
}

// Matched is the agent and key that the owner approved by typing the right pairing code. Only [Expected.Match] makes a
// non-zero one, so the publish that adds an agent's key from a join takes this type and refuses the zero value.
type Matched struct {
	agent    string
	key      ssh.PublicKey
	inviteID string
}

func (m Matched) Agent() string { return m.agent }

func (m Matched) Key() ssh.PublicKey { return m.key }

func (m Matched) InviteID() string { return m.inviteID }
