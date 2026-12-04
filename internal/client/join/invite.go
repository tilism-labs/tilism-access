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
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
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
	ErrBadJoin  = errors.New("the join that the coordination service served does not verify against its invite")
	ErrUnsealed = errors.New("the invite has no seal, because the coordination service dropped it, so this device has no part of it to open and can't approve it")
	// ErrMismatch is a well-formed pairing code that is not the one this device computes, which counts toward the 3 tries. It
	// names no code, so that no code reaches a log.
	ErrMismatch = errors.New("that is not the pairing code")
	// ErrWayClosed is an input of a way that the run no longer takes, because the approver has shown its code as text or its
	// role swap's QR code in it, or an Approve in a run that showed neither. It counts for nothing, because no code crossed by
	// that way.
	ErrWayClosed = errors.New("this run has shown the pairing code another way, so it takes no input of this way")
	// ErrNoProof is a role swap whose new device has sent no proof yet, so the approver still waits for it and offers no
	// Approve. It counts for nothing.
	ErrNoProof = errors.New("the new device has sent no proof of the role swap yet")
	// ErrSwapFailed is a role swap's proof that does not verify under this run's secret and view, so the approver cancels
	// the run at once with MISMATCH. It is an [ErrMismatch] too.
	ErrSwapFailed error = swapFailed{}
)

type swapFailed struct{}

func (swapFailed) Error() string {
	return "the proof of the role swap that the new device sent does not verify, so the new device did not read this device's QR code"
}

func (swapFailed) Is(target error) bool { return target == ErrMismatch }

// errOtherFlow is a verified invite, or a join of one, of a pairing flow other than the one that the call approves. Each
// call names its flow, so no value of one flow reaches the other flow's publish.
func errOtherFlow(flow agentdoc.Flow) error {
	return fmt.Errorf("%w: it is of the flow %q", errNotThisFlow, flow)
}

var errNotThisFlow = errors.New("the invite is of another flow than the one this call approves")

var errNoPins = errors.New("join: a device invite's code needs the pin store that keeps the way that it crossed")

var errWantNames = errors.New("a Want names exactly 1 of an agent and a label, and this one names none or both")

var errTokenKind = errors.New("this invite is of the other kind than the token asked for")

// Pending is an invite that this device has made and that is waiting for a join, holding the invite secret in memory only
// until [Pending.Forget] clears it once the token is printed. The zero value holds no secret and refuses every use.
type Pending struct {
	flow     agentdoc.Flow
	name     string
	tenant   string
	inviteID string
	doc      []byte
	seal     []byte
	expires  time.Time
	version  uint64
	hash     string
	secret   *secret
}

type inviteFields struct {
	id, key     string
	ts, expires uint64
}

// NewInvite makes the invite of 1 run for agent in tenant, expiring [InviteLife] after now, and keeps the seed in memory
// only. The invite is sealed to the read keys of head and the token carries its version and hash, so that the joining machine
// has an anchor that the coordination service never chose. head must be a [policydoc.Parsed] that [policydoc.Parse] made.
func NewInvite(rand io.Reader, now time.Time, tenant, agent string, head policydoc.Parsed) (*Pending, error) {
	return makePending(rand, now, tenant, agentdoc.FlowAgentInvite, agent, head, func(f inviteFields, headDoc policydoc.Doc) ([]byte, []byte, error) {
		inv := agentdoc.Invite{Agent: agent, Expires: f.expires, InviteID: f.id, InviteKey: f.key, Tenant: tenant, TS: f.ts}
		return sealed(inv, headDoc, agentdoc.SealInvite, agentdoc.DecodeInvite)
	})
}

// NewDeviceInvite is [NewInvite] for a device invite, for the new owner device that the owner calls label. It refuses what
// NewInvite refuses, and a label that is no account name.
func NewDeviceInvite(rand io.Reader, now time.Time, tenant, label string, head policydoc.Parsed) (*Pending, error) {
	return makePending(rand, now, tenant, agentdoc.FlowDeviceInvite, label, head, func(f inviteFields, headDoc policydoc.Doc) ([]byte, []byte, error) {
		inv := agentdoc.DeviceInvite{Label: label, Expires: f.expires, InviteID: f.id, InviteKey: f.key, Tenant: tenant, TS: f.ts}
		return sealed(inv, headDoc, agentdoc.SealDeviceInvite, agentdoc.DecodeDeviceInvite)
	})
}

// makePending is the 1 builder of both constructors, so that the ID, the seed, the invite key and the times of the 2 kinds
// can't drift.
func makePending(rand io.Reader, now time.Time, tenant string, flow agentdoc.Flow, name string, head policydoc.Parsed, build func(inviteFields, policydoc.Doc) (doc, seal []byte, err error)) (*Pending, error) {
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
	fields := inviteFields{
		id: hex.EncodeToString(id[:]), key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ts: ts, expires: ts + uint64(InviteLife/time.Second),
	}
	doc, seal, err := build(fields, headDoc)
	if err != nil {
		return nil, err
	}
	return &Pending{
		flow: flow, name: name, tenant: tenant, inviteID: fields.id, doc: doc, seal: seal, expires: now.Truncate(time.Second).Add(InviteLife),
		version: headDoc.Version, hash: head.Hash(), secret: newSecret(seed[:]),
	}, nil
}

// sealed seals inv to the read keys of head with seal and returns the canonical bytes of the invite with the commits that seal
// set, which are what the device signs, and the seal's bytes. No reveal nonce outlives seal.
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

// Token is the join token of this agent invite for the account acct; a device invite has only [Pending.DeviceToken]. It
// fails with [ErrForgotten] once the secret is cleared, and refuses an account of another tenant or one that
// [keys.AccountOf] did not make, because [DecodeToken] refuses a token whose account is in another spelling. The token
// shares the secret, so that [Pending.Forget] ends it too.
func (p *Pending) Token(acct keys.Account) (Token, error) {
	body, err := p.tokenBody(acct, agentdoc.FlowAgentInvite)
	if err != nil {
		return Token{}, err
	}
	return Token{body}, nil
}

// DeviceToken is the device token of this device invite, by the checks of [Pending.Token], with the invite's label and the
// version and hash of the head that the invite is sealed to. It refuses an agent invite.
func (p *Pending) DeviceToken(acct keys.Account) (DeviceToken, error) {
	body, err := p.tokenBody(acct, agentdoc.FlowDeviceInvite)
	if err != nil {
		return DeviceToken{}, err
	}
	return DeviceToken{body}, nil
}

// tokenBody is the 9 words after the first of the token of flow, shared by [Pending.Token] and [Pending.DeviceToken] so that
// both hold to 1 set of checks. A Pending of the other flow is refused here and nowhere else.
func (p *Pending) tokenBody(acct keys.Account, flow agentdoc.Flow) (tokenBody, error) {
	if _, err := p.secret.get(); err != nil {
		return tokenBody{}, err
	}
	if p.flow != flow {
		return tokenBody{}, errTokenKind
	}
	if acct.Tenant != p.tenant {
		return tokenBody{}, errors.New("the account is another tenant's than the invite's")
	}
	if made, err := keys.AccountOf(acct.Tenant, acct.URL, acct.Pin); err != nil || made != acct {
		return tokenBody{}, errors.New("the account is not in the spelling that an account token has, so the machine that joins could not read a token for it")
	}
	return tokenBody{
		name: p.name, acct: acct, inviteID: p.inviteID, inviteHash: sha256.Sum256(p.doc), secret: p.secret, version: p.version,
		hash: p.hash,
	}, nil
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
	kind := "invite"
	if p.flow == agentdoc.FlowDeviceInvite {
		kind = "device invite"
	}
	_, _ = io.WriteString(f, kind+" "+p.inviteID+" for "+p.name+" (secret not shown)")
}

// Want is the invite that an approver approves: the tenant of this device's head, and the invite_id and the name that the
// owner's command named. Exactly 1 of Agent and Label is set, and [Want.Verify] refuses a Want with both or neither, so that
// no Want has a default flow. Doc is the invite's bytes on the device whose run made it ([Pending.Want]), and nil on any
// other run.
type Want struct {
	Tenant, InviteID, Agent, Label string
	Doc                            []byte
}

func (p *Pending) Want() Want {
	w := Want{Tenant: p.tenant, InviteID: p.inviteID, Doc: p.doc}
	if p.flow == agentdoc.FlowDeviceInvite {
		w.Label = p.name
	} else {
		w.Agent = p.name
	}
	return w
}

func (w Want) flow() (agentdoc.Flow, string, error) {
	switch {
	case w.Agent != "" && w.Label == "":
		return agentdoc.FlowAgentInvite, w.Agent, nil
	case w.Label != "" && w.Agent == "":
		return agentdoc.FlowDeviceInvite, w.Label, nil
	}
	return "", "", errWantNames
}

type inviteFacts struct {
	tenant, inviteID, name string
	expires                uint64
}

func factsOf(v agentdoc.VerifiedInvite) inviteFacts {
	if inv, ok := v.Invite(); ok {
		return inviteFacts{tenant: inv.Tenant, inviteID: inv.InviteID, name: inv.Agent, expires: inv.Expires}
	}
	inv, _ := v.DeviceInvite()
	return inviteFacts{tenant: inv.Tenant, inviteID: inv.InviteID, name: inv.Label, expires: inv.Expires}
}

// verifyInviteOf is the 1 place where a flow picks the namespace and the signers of an invite. An agent invite's signers are
// head's admin keys and a device invite's are its read keys, because a read key signs a device invite with no touch and the
// device enters the policy only by the publish that the admin keys sign.
func verifyInviteOf(flow agentdoc.Flow, head policydoc.Doc) (func(context.Context, sigdoc.Verifier, []ssh.PublicKey, string, []byte, []byte) (agentdoc.VerifiedInvite, error), []ssh.PublicKey) {
	if flow == agentdoc.FlowDeviceInvite {
		return agentdoc.VerifyDeviceInvite, readKeysOf(head)
	}
	return agentdoc.VerifyInvite, policydoc.NamespaceKeys(head)
}

func readKeysOf(head policydoc.Doc) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, r := range head.ReadKeys.All() {
		if k, err := names.KeyLine(r.Key); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

// invitingDevice is the `device` of the read key of head that is signer, the owner device that the approver names before it
// asks for the code. Keys are compared by encoding, as the verifier trusts them.
func invitingDevice(head policydoc.Doc, signer ssh.PublicKey) (string, error) {
	for _, r := range head.ReadKeys.All() {
		if k, err := names.KeyLine(r.Key); err == nil && bytes.Equal(k.Marshal(), signer.Marshal()) {
			return r.Device, nil
		}
	}
	return "", errors.New("join: the device invite verified under a read key that the head does not hold")
}

type joinFacts struct {
	key ssh.PublicKey
	deviceKeys
}

func verifyJoinOf(ctx context.Context, v sigdoc.Verifier, verified agentdoc.VerifiedInvite, entry *commonv1.Entry) (joinFacts, error) {
	if verified.Flow() == agentdoc.FlowDeviceInvite {
		join, err := agentdoc.VerifyDeviceJoin(ctx, v, verified, entry.GetObject(), entry.GetSigs())
		if err != nil {
			return joinFacts{}, err
		}
		key, err := join.PublicKey()
		return joinFacts{key: key, deviceKeys: deviceKeys{kind: join.Kind, readKey: join.ReadKey, sealKey: join.SealKey}}, err
	}
	join, err := agentdoc.VerifyJoin(ctx, v, verified, entry.GetObject(), entry.GetSigs())
	if err != nil {
		return joinFacts{}, err
	}
	key, err := join.PublicKey()
	return joinFacts{key: key}, err
}

// Verify checks the invite and join served for w, an agent invite under head's admin keys or a device invite under its read
// keys, and returns the join the approver may open its seal entry for. Refusals come in order: an invite that fails
// verification, one that is not w's ([ErrNotThisInvite]), then [ErrExpired], [ErrUnsealed], and a bad or absent join
// ([ErrBadJoin]).
func (w Want) Verify(ctx context.Context, v sigdoc.Verifier, head policydoc.Doc, stored *ownerv1.StoredInvite, now time.Time) (*Joined, error) {
	verified, _, err := w.VerifyInvite(ctx, v, head, stored)
	if err != nil {
		return nil, err
	}
	inv := factsOf(verified)
	expires := time.Unix(int64(inv.expires), 0) //nolint:gosec // G115: the decoders hold expires to 2^53-1
	if !now.Before(expires) {
		return nil, ErrExpired
	}
	if len(stored.GetSeal()) == 0 {
		return nil, ErrUnsealed
	}
	entry := stored.GetJoin()
	if len(entry.GetSigs()) != 2 {
		return nil, fmt.Errorf("%w: %w", ErrBadJoin, ErrNoJoin)
	}
	join, err := verifyJoinOf(ctx, v, verified, entry)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadJoin, err)
	}
	j := &Joined{
		tenant: inv.tenant, inviteID: inv.inviteID, expires: expires, verified: verified,
		join: bytes.Clone(entry.GetObject()), key: join.key, deviceKeys: join.deviceKeys, seal: bytes.Clone(stored.GetSeal()),
	}
	if verified.Flow() == agentdoc.FlowDeviceInvite {
		j.label = inv.name
	} else {
		j.agent = inv.name
	}
	return j, nil
}

// VerifyInvite is the invite half of [Want.Verify], for a caller that reads an invite before any device has joined it, and
// refuses as Verify's first steps do. For a device invite it also returns the inviting device, the `device` of the read key of
// head that signed it, and "" for an agent invite.
func (w Want) VerifyInvite(ctx context.Context, v sigdoc.Verifier, head policydoc.Doc, stored *ownerv1.StoredInvite) (agentdoc.VerifiedInvite, string, error) {
	flow, name, err := w.flow()
	if err != nil {
		return agentdoc.VerifiedInvite{}, "", err
	}
	payload, sig := stored.GetInvite().GetPayload(), stored.GetInvite().GetSig()
	if w.Doc != nil && !bytes.Equal(payload, w.Doc) {
		return agentdoc.VerifiedInvite{}, "", ErrNotThisInvite
	}
	verify, signers := verifyInviteOf(flow, head)
	verified, err := verify(ctx, v, signers, w.Tenant, payload, sig)
	if err != nil {
		return agentdoc.VerifiedInvite{}, "", err
	}
	if got := verified.Flow(); got != flow {
		return agentdoc.VerifiedInvite{}, "", errOtherFlow(got)
	}
	if inv := factsOf(verified); inv.inviteID != w.InviteID || inv.name != name {
		return agentdoc.VerifiedInvite{}, "", ErrNotThisInvite
	}
	if flow != agentdoc.FlowDeviceInvite {
		return verified, "", nil
	}
	by, err := invitingDevice(head, verified.Signer())
	if err != nil {
		return agentdoc.VerifiedInvite{}, "", err
	}
	return verified, by, nil
}

type deviceKeys struct {
	kind, readKey, sealKey string
}

func (d deviceKeys) Kind() string { return d.kind }

func (d deviceKeys) ReadKey() string { return d.readKey }

func (d deviceKeys) SealKey() string { return d.sealKey }

// Joined is a join that [Want.Verify] accepted. The zero value refuses every use.
type Joined struct {
	tenant, inviteID string
	agent, label     string
	expires          time.Time
	verified         agentdoc.VerifiedInvite
	join             []byte
	key              ssh.PublicKey
	deviceKeys
	seal []byte
}

func (j *Joined) Label() string { return j.label }

func (j *Joined) Expires() time.Time { return j.expires }

func (j *Joined) Invite() agentdoc.VerifiedInvite { return j.verified }

func (j *Joined) Seal() []byte { return bytes.Clone(j.seal) }

func (j *Joined) Document() []byte { return bytes.Clone(j.join) }

// Expect computes, by [agentdoc.InviteCode], the code that the agent shows for the reveal nonce of device, this device's own
// label; the caller clears nonce. The code is never returned, shown or written, only compared by [Expected.Match], and a join
// of a device invite is refused with [errOtherFlow].
func (j *Joined) Expect(device string, nonce []byte) (*Expected, error) {
	if err := j.readyFor(agentdoc.FlowAgentInvite); err != nil {
		return nil, err
	}
	code, err := agentdoc.InviteCode(j.tenant, j.inviteID, device, j.key, nonce)
	if err != nil {
		return nil, err
	}
	return &Expected{code: []byte(code), end: j.expires, matched: j.matched()}, nil
}

// ExpectDevice is [Joined.Expect] for a device invite, whose code also binds head, this approver's verified head hash. The
// caller passes its own verified head's hash and no field of the stored invite or token, so an approver on another head
// shows a mismatching code. It refuses an agent invite's join with [errOtherFlow], and a nil pins, because a device run
// with no store of its way would take every way at once.
func (j *Joined) ExpectDevice(device string, nonce []byte, head string, pins *Pins) (*Expected, error) {
	if err := j.readyFor(agentdoc.FlowDeviceInvite); err != nil {
		return nil, err
	}
	if pins == nil {
		return nil, errNoPins
	}
	code, err := agentdoc.DeviceInviteCode(j.tenant, j.inviteID, device, j.key, nonce, head)
	if err != nil {
		return nil, err
	}
	view := &runView{tenant: j.tenant, runID: j.inviteID, device: device, key: j.key, nonce: bytes.Clone(nonce), head: head}
	return &Expected{code: []byte(code), end: j.expires, matched: j.matched(), pins: pins, view: view}, nil
}

// matched is the [Matched] of j, which only an [Expected] of j hands out, on a match.
func (j *Joined) matched() Matched {
	return Matched{flow: j.verified.Flow(), agent: j.agent, label: j.label, key: j.key, inviteID: j.inviteID, deviceKeys: j.deviceKeys}
}

// readyFor is [ErrNoJoin] for a Joined that holds no verified join, and [errOtherFlow] for one of another flow, which
// keeps each flow's code from being computed over the other's join.
func (j *Joined) readyFor(flow agentdoc.Flow) error {
	if j == nil || j.key == nil {
		return ErrNoJoin
	}
	if got := j.verified.Flow(); got != flow {
		return errOtherFlow(got)
	}
	return nil
}

// Expected is the 1 checker of the pairing code on an approver: every way's input reaches 1 of its Match methods, which
// answer the same [Matched] or errors, so the caller counts every way's miss as 1 count.
type Expected struct {
	code    []byte
	end     time.Time
	matched Matched
	// confirm is the confirmation code of device-signin, which [Expected.Confirm] shows only for a match.
	confirm []byte
	pins    *Pins
	view    *runView
}

// runView is the approver's own view of a device run, the inputs of its code, over which the role swap's proof
// verifies.
type runView struct {
	tenant, runID, device, head string
	key                         ssh.PublicKey
	nonce                       []byte
}

// Match compares typed, the owner's line without its line ending, with the expected code in constant time; a differing code
// is [ErrMismatch], which counts as a miss. [agentdoc.ErrTypo] for input that is no code and [ErrWayClosed] for a run that
// showed its code another way count for nothing. It refuses with [ErrExpired] at or after expires, before reading anything,
// and with [ErrNoJoin] once [Expected.Forget] has run.
func (e *Expected) Match(typed []byte, now time.Time) (Matched, error) {
	if err := e.takes(WayNone, now); err != nil {
		return Matched{}, err
	}
	got, err := agentdoc.ReadCode(typed)
	if err != nil {
		return Matched{}, err
	}
	return e.compare(got)
}

// MatchScan is [Expected.Match] for scan, the bytes the approver's camera read. A payload of another run, device or count of
// fields is a [*agentdoc.PayloadError], which counts for nothing, and agent-invite or a run that showed its code another way
// is [ErrWayClosed].
func (e *Expected) MatchScan(scan []byte, now time.Time) (Matched, error) {
	if err := e.takesDevice(WayNone, now); err != nil {
		return Matched{}, err
	}
	want := agentdoc.PayloadWant{Flow: e.matched.flow, RunID: e.view.runID, Device: e.view.device, Kind: agentdoc.KindCode}
	got, _, err := agentdoc.ReadPayload(scan, want)
	if err != nil {
		return Matched{}, err
	}
	return e.compare(got)
}

// MatchShown is the owner's Approve in compare and confirm, which counts as 1 matching input. It is [ErrWayClosed] unless
// the run has shown its code as text ([Expected.ShowText]), because an Approve with no code shown crossed nothing.
func (e *Expected) MatchShown(now time.Time) (Matched, error) {
	if err := e.takesDevice(WayText, now); err != nil {
		return Matched{}, err
	}
	return e.matched, nil
}

// MatchProof verifies proof, the role swap's proof that the coordination service stored, in constant time against the
// run's secret and this device's view of the run. An empty proof is [ErrNoProof] and counts for nothing, a proof that does
// not verify is [ErrSwapFailed], on which the caller cancels at once, and a run that has not shown its role swap's QR code
// is [ErrWayClosed].
func (e *Expected) MatchProof(proof []byte, now time.Time) (Matched, error) {
	if err := e.takesDevice(WaySwap, now); err != nil {
		return Matched{}, err
	}
	if len(proof) == 0 {
		return Matched{}, ErrNoProof
	}
	_, secret, err := e.pins.readWay(e.view.runID)
	defer clear(secret[:])
	if err != nil {
		return Matched{}, err
	}
	v := e.view
	ok, err := agentdoc.VerifySwapProof(proof, secret, e.matched.flow, v.tenant, v.runID, v.device, v.key, v.nonce, nil, v.head)
	switch {
	case err != nil:
		return Matched{}, fmt.Errorf("join: the role swap's proof could not be checked against this device's view of the run: %w", err)
	case !ok:
		return Matched{}, ErrSwapFailed
	}
	return e.matched, nil
}

// ShowText records that the run shows its code as text and returns that text ([FormatCode]). The record is kept with the run's
// pin, so from then on the run takes no typed code, no scan and no role swap; a run that showed its role swap's QR code first,
// or agent-invite, is [ErrWayClosed].
func (e *Expected) ShowText() (string, error) {
	if err := e.device(); err != nil {
		return "", err
	}
	if err := e.pins.ShowText(e.view.runID); err != nil {
		return "", err
	}
	return FormatCode(string(e.code)), nil
}

// ShowSwap records that the run shows its role swap's QR code and returns the payload it carries, drawing the run's secret from
// rand the first time; from then on the run takes no other way. A run that showed its code as text first is [ErrWayClosed], as is
// agent-invite. The payload holds the secret, so the caller puts it in no log.
func (e *Expected) ShowSwap(rand io.Reader) (string, error) {
	if err := e.device(); err != nil {
		return "", err
	}
	secret, err := e.pins.ShowSwap(e.view.runID, rand)
	defer clear(secret[:])
	if err != nil {
		return "", err
	}
	return agentdoc.Payload(e.matched.flow, e.view.runID, e.view.device, agentdoc.KindCode, string(e.code), &secret)
}

func (e *Expected) Shown() (Way, error) {
	if e == nil || e.code == nil {
		return WayNone, ErrNoJoin
	}
	if e.view == nil {
		return WayNone, nil
	}
	return e.pins.Way(e.view.runID)
}

// takes is the check before every input: an Expected that holds a code ([ErrNoJoin] once [Expected.Forget] has run), a clock
// before the run's end ([ErrExpired]), and a run whose shown way is want ([ErrWayClosed] otherwise).
func (e *Expected) takes(want Way, now time.Time) error {
	if e == nil || e.code == nil {
		return ErrNoJoin
	}
	if !now.Before(e.end) {
		return ErrExpired
	}
	way, err := e.Shown()
	switch {
	case err != nil:
		return err
	case way != want:
		return ErrWayClosed
	}
	return nil
}

func (e *Expected) takesDevice(want Way, now time.Time) error {
	if err := e.device(); err != nil {
		return err
	}
	return e.takes(want, now)
}

// device is [ErrNoJoin] for an Expected that holds no code and [ErrWayClosed] for one of agent-invite, whose code crosses by
// typing alone.
func (e *Expected) device() error {
	switch {
	case e == nil || e.code == nil:
		return ErrNoJoin
	case e.view == nil:
		return ErrWayClosed
	}
	return nil
}

// compare checks got, a well-formed code, in constant time: the match, or [ErrMismatch].
func (e *Expected) compare(got string) (Matched, error) {
	if subtle.ConstantTimeCompare([]byte(got), e.code) != 1 {
		return Matched{}, ErrMismatch
	}
	return e.matched, nil
}

// Forget clears the expected code and this device's E once the prompt has ended, matched or cancelled, so neither is held
// longer than needed. Every Match method then refuses with [ErrNoJoin], which counts as no miss.
func (e *Expected) Forget() {
	if e != nil {
		clear(e.code)
		e.code = nil
		clear(e.confirm)
		e.confirm = nil
		if e.view != nil {
			clear(e.view.nonce)
			e.view.nonce = nil
		}
	}
}

// Format prints that a code is expected, and never the code, in every verb.
func (e *Expected) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "the expected pairing code (not shown)")
}

// Matched is the agent or device and its key that the owner approved by typing the right pairing code. Only [Expected.Match]
// makes a non-zero one, so a publish that adds a key from a join takes this type, refuses the zero value and refuses the other
// flow by [Matched.Flow].
type Matched struct {
	flow     agentdoc.Flow
	agent    string
	label    string
	key      ssh.PublicKey
	inviteID string
	// requestID is the join request's request_id for the flow device-signin, and empty in the invite flows, so that each
	// publish holds a match to its own run.
	requestID string
	deviceKeys
}

func (m Matched) Flow() agentdoc.Flow { return m.flow }

func (m Matched) Agent() string { return m.agent }

func (m Matched) Label() string { return m.label }

func (m Matched) Key() ssh.PublicKey { return m.key }

func (m Matched) InviteID() string { return m.inviteID }

func (m Matched) RequestID() string { return m.requestID }
