package join

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/proto/agent/v1/agentv1connect"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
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

var ErrDeviceTokenVersion = errors.New("that device token was made by another version of Tilism Access. Make a device invite with a version that this one reads")

var deviceToken = tokenKind{
	word: deviceTokenWord, family: deviceTokenFamily, words: deviceTokenWords,
	malformed: ErrMalformedDeviceToken, otherVersion: ErrDeviceTokenVersion,
}

// DeviceToken is the device token, which the owner carries by hand from the inviting device to a new owner device. It
// holds the invite secret, a bearer secret until the invite expires, and prints no secret in any verb.
type DeviceToken struct{ tokenBody }

// DecodeDeviceToken reads text as a device token of 10 words split at any white space, by the steps that [DecodeToken]
// reads a join token by. Text over [machine.MaxToken] bytes is refused before it is split, another first word that
// starts with "tlmaccess-device-" is [ErrDeviceTokenVersion], and any other text is [ErrMalformedDeviceToken]. No
// refusal repeats a word of the text, since it may hold the secret.
func DecodeDeviceToken(text string) (DeviceToken, error) {
	f, err := deviceToken.split(text)
	if err != nil {
		return DeviceToken{}, err
	}
	b, ok := readTokenBody(f)
	if !ok {
		return DeviceToken{}, ErrMalformedDeviceToken
	}
	t := DeviceToken{tokenBody: b}
	if err := deviceToken.spelled(f, t.Encode, t.Forget); err != nil {
		return DeviceToken{}, err
	}
	return t, nil
}

// Encode is the text of the token, the only writer of the secret. It fails with [ErrForgotten] once the secret is cleared.
func (t DeviceToken) Encode() (string, error) { return t.encode(deviceTokenWord) }

// Label is the invite's label, which the new device shows and nothing trusts.
func (t DeviceToken) Label() string { return t.name }

func (t DeviceToken) Account() keys.Account { return t.acct }

func (t DeviceToken) InviteID() string { return t.inviteID }

// InviteHash is the SHA-256 of the device invite's bytes, which the new device holds the invite that it fetches to.
func (t DeviceToken) InviteHash() [sha256.Size]byte { return t.inviteHash }

// Anchor is the version and hash of the head that the inviting device verified, which the new device trusts first. The
// owner carries it by hand, so the coordination service never chooses it.
func (t DeviceToken) Anchor() (version uint64, hash string) { return t.version, t.hash }

// JoinAnchor is where the new device's walk of the owner's chain starts: the token's VERSION and HASH, and its TENANT.
func (t DeviceToken) JoinAnchor() Anchor {
	return Anchor{Version: t.version, Hash: t.hash, Tenant: t.acct.Tenant}
}

// AnchorCheck is the 32 lower-case hexadecimal digits that the inviting device shows beside TENANT and VERSION while the
// invite waits, computed from the token's own INVITE_HASH and HASH and checked against nothing else. It fails only for a
// zero DeviceToken.
func (t DeviceToken) AnchorCheck() (string, error) { return agentdoc.AnchorCheck(t.inviteHash, t.hash) }

// ErrDeviceKeyIsInviteKey is a new device whose admin key or read key is the invite's key, which [DeviceToken.NewJoin]
// refuses before anything is signed.
var ErrDeviceKeyIsInviteKey = errors.New("a key of the new device is the invite's key, so the join would prove nothing about the device")

// ErrDeviceKeysAreOneKey is a new device whose admin key and read key are 1 key, which [DeviceToken.NewJoin] refuses before
// signing, because the approver would refuse the join and cancel the invite.
var ErrDeviceKeysAreOneKey = errors.New("the new device's admin key and read key are 1 key, which a device join may not name")

// DeviceKeys is the new device's admin key and read key, how it says that it holds the admin key, and its seal key, which
// is empty for a device that has no place to hold one.
type DeviceKeys struct {
	Key, ReadKey  ssh.PublicKey
	Kind, SealKey string
}

// NewJoin is the device join of the new device that holds k for the token's invite, read back with
// [agentdoc.DecodeDeviceJoin] so that bytes the service would refuse are never signed. It first refuses an admin key or a
// read key that is the invite key or its FIDO twin, because the token's holders hold that secret. It refuses an admin key
// and a read key that are 1 key with [ErrDeviceKeysAreOneKey].
func (t DeviceToken) NewJoin(k DeviceKeys, now time.Time) ([]byte, error) {
	if k.Key == nil || k.ReadKey == nil {
		return nil, errors.New("the join needs the device's admin key and read key")
	}
	if sshsig.SecretID(k.Key) == sshsig.SecretID(k.ReadKey) {
		return nil, ErrDeviceKeysAreOneKey
	}
	if err := t.checkJoinInputs(now, ErrDeviceKeyIsInviteKey, k.Key, k.ReadKey); err != nil {
		return nil, err
	}
	doc, err := canon.Encode(agentdoc.DeviceJoin{
		InviteID: t.inviteID, Key: authorizedLine(k.Key), Kind: k.Kind, ReadKey: authorizedLine(k.ReadKey), SealKey: k.SealKey,
		Tenant: t.acct.Tenant, TS: uint64(now.Unix()), //nolint:gosec // G115: checkJoinInputs holds the clock after 1970
	})
	if err != nil {
		return nil, err
	}
	if _, err := agentdoc.DecodeDeviceJoin(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// InviteSig is the invite key's signature of doc, made by [DeviceToken.NewJoin], in [agentdoc.NamespaceDeviceJoin]. It
// shows that the new device holds the token.
func (t DeviceToken) InviteSig(doc []byte) ([]byte, error) {
	inviteKey, err := t.inviteSigner()
	if err != nil {
		return nil, err
	}
	return sshsig.Sign(inviteKey, agentdoc.NamespaceDeviceJoin, doc)
}

// ServedInvite holds the invite that the service served, raw, to the token: its size, its hash, its decoder as a device
// invite, and the token's own tenant and invite ID. Nothing of the invite is trusted before it passes.
func (t DeviceToken) ServedInvite(raw []byte) (agentdoc.TokenInvite, error) {
	return agentdoc.TokenDeviceInvite(raw, t.inviteHash, t.acct.Tenant, t.inviteID)
}

// Code is the pairing code that the new device shows for the reveal of device, whose nonce the caller has checked with
// [agentdoc.TokenInvite.CheckReveal]. The head that the code binds is the token's own HASH and nothing that the service
// served, so that an approver on another head computes another code.
func (t DeviceToken) Code(device string, adminKey ssh.PublicKey, nonce []byte) (string, error) {
	return agentdoc.DeviceInviteCode(t.acct.Tenant, t.inviteID, device, adminKey, nonce, t.hash)
}

// ProveSigner is [tokenBody.CallSigner] for ProveInvite, which the invite key calls only for a device invite, because the
// agent invite has no role swap.
func (t DeviceToken) ProveSigner(now func() time.Time) coordinator.Signer {
	return t.pinned(agentv1connect.AgentServiceProveInviteProcedure, now, readauth.MakeCall)
}

// Payload is the scan payload of the 7 fields of code, the [DeviceToken.Code] of the reveal of device, which the new device
// shows as a QR code beside the code's text. It holds no secret.
func (t DeviceToken) Payload(device, code string) (string, error) {
	return agentdoc.Payload(agentdoc.FlowDeviceInvite, t.inviteID, device, agentdoc.KindCode, code, nil)
}

// ReadSwap reads scan, the bytes that the camera read from the approver device's role-swap QR code, held to this
// token's invite and the device of the reveal that the run took. It returns the code and the secret that the payload
// holds, and a refusal is a [*agentdoc.PayloadError].
func (t DeviceToken) ReadSwap(scan []byte, device string) (string, *[agentdoc.SwapSecretSize]byte, error) {
	return agentdoc.ReadPayload(scan, agentdoc.PayloadWant{Flow: agentdoc.FlowDeviceInvite, RunID: t.inviteID, Device: device, Kind: agentdoc.KindCode, Swap: true})
}

// SwapProof is the proof of the role swap that the new device sends when scanned, the code in the approver's payload, is its
// own [DeviceToken.Code] of the reveal of device, compared in constant time. A code that differs is [ErrMismatch], for which
// nothing is sent. It clears secret before it returns, whatever the answer, because the secret is used only as this HMAC key.
func (t DeviceToken) SwapProof(device string, adminKey ssh.PublicKey, nonce []byte, scanned string, secret *[agentdoc.SwapSecretSize]byte) ([32]byte, error) {
	if secret == nil {
		return [32]byte{}, errors.New("the role swap's payload holds no secret, so no proof can be made")
	}
	defer clear(secret[:])
	own, err := t.Code(device, adminKey, nonce)
	if err != nil {
		return [32]byte{}, err
	}
	if subtle.ConstantTimeCompare([]byte(own), []byte(scanned)) != 1 {
		return [32]byte{}, ErrMismatch
	}
	return agentdoc.SwapProof(*secret, agentdoc.FlowDeviceInvite, t.acct.Tenant, t.inviteID, device, adminKey, nonce, nil, t.hash)
}

// Forget clears the secret of the token and of every copy of it.
func (t DeviceToken) Forget() { t.secret.forget() }

// Format prints the token without its secret, in every verb, so that %v, %+v, %#v and a log line never print it.
func (t DeviceToken) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, deviceTokenWord+" "+t.name+" "+t.acct.Tenant+" (secret not shown)")
}
