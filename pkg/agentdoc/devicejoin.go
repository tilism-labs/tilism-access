package agentdoc

import (
	"context"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// NamespaceDeviceJoin is the SSHSIG namespace of a device join. Both signatures of a device join are in it.
const NamespaceDeviceJoin = "tlmaccess-device-join"

// MaxDeviceJoin is the largest device join, in bytes, which is [MaxJoin].
const MaxDeviceJoin = MaxJoin

const deviceJoinValues = 8

// DeviceJoin is what a new owner device says to bring its keys to an open device invite, signed by the invite key and
// by Key. Nothing in it is trusted until [VerifyDeviceJoin] has checked both, and nothing may rely on Kind, which is
// the device's own report.
type DeviceJoin struct {
	// InviteID names the device invite that the join is for. [VerifyDeviceJoin] compares it with the stored invite's.
	InviteID string `bundle:"invite_id"`
	// Key is the key line of the new device's admin key, of any type that a key line may have and with no comment, which
	// signs the join and is the key that the approver's publish adds.
	Key string `bundle:"key"`
	// Kind is how the new device says that it holds Key, 1 of [policydoc.AdminKinds] other than [policydoc.KindRecovery].
	Kind string `bundle:"kind"`
	// ReadKey is the key line of the new device's read key, ssh-ed25519 or ecdsa-sha2-nistp256 with no comment.
	ReadKey string `bundle:"read_key"`
	// SealKey is the new device's seal key, which its read key carries, or empty for a device that has no place to hold one.
	SealKey string `bundle:"seal_key,omitempty"`
	// Tenant is the tenant of the invite. [VerifyDeviceJoin] compares it with the stored invite's.
	Tenant string `bundle:"tenant"`
	TS     uint64 `bundle:"ts"`
}

// DecodeDeviceJoin decodes raw as a device join and holds it to the rules of the fields, but it reads bytes that nobody
// has checked, so the coordinator and the approver call [VerifyDeviceJoin]. A tenant outside its grammar is refused with
// [bundle.ErrName], an invite_id or a kind outside its set with [bundle.ErrInvalid], [policydoc.KindRecovery] included
// because a recovery key stays off every device. A bad key, read_key or seal_key is refused with [bundle.ErrKey].
func DecodeDeviceJoin(raw []byte) (DeviceJoin, error) {
	return canon.DecodeChecked(raw, limits(MaxDeviceJoin, names.MaxKeyLine, deviceJoinValues), DeviceJoin.validate)
}

func (j DeviceJoin) validate() error {
	if err := validateIDs(j.Tenant, "invite_id", j.InviteID); err != nil {
		return err
	}
	if err := checkDeviceKeys(j.Kind, j.Key, j.ReadKey); err != nil {
		return err
	}
	// A device join's seal_key is optional, for a device that has no place to hold one, and a join request's is not.
	if j.SealKey != "" {
		if _, err := names.SealKey(j.SealKey); err != nil {
			return err
		}
	}
	return nil
}

// checkDeviceKeys holds the kind, the admin key and the read key of a joining device to their rules. A kind outside
// [policydoc.AdminKinds] or [policydoc.KindRecovery] is [bundle.ErrInvalid], and a key or readKey that is not exactly 1
// public key without a comment, or a readKey that is not ssh-ed25519 or ecdsa-sha2-nistp256, is [bundle.ErrKey].
func checkDeviceKeys(kind, key, readKey string) error {
	if !slices.Contains(policydoc.AdminKinds(), kind) || kind == policydoc.KindRecovery {
		return invalid("kind %s is none of the kinds that a joining device may take", quote(kind))
	}
	if _, err := parseBareKey("key", key); err != nil {
		return err
	}
	read, err := parseBareKey("read_key", readKey)
	if err != nil {
		return err
	}
	if t := read.Type(); t != ssh.KeyAlgoED25519 && t != ssh.KeyAlgoECDSA256 {
		return refuse(bundle.ErrKey, "read_key is %s, and a read key is ssh-ed25519 or ecdsa-sha2-nistp256", t)
	}
	return nil
}

// PublicKey parses the admin key, which is what the second signature of a device join is verified under. It fails only
// for a join that [DecodeDeviceJoin] did not produce, and the error wraps [bundle.ErrKey].
func (j DeviceJoin) PublicKey() (ssh.PublicKey, error) { return names.KeyLine(j.Key) }

func (j DeviceJoin) scope() (tenant, inviteID string) { return j.Tenant, j.InviteID }

// VerifyDeviceJoin is [VerifyJoin] for a device join: sigs must hold signatures by the invite key of verified and by the
// join's key over payload, and verified must be a device invite from [VerifyDeviceInvite], or the join is refused with
// [bundle.ErrScope]. It refuses a join whose read_key is the invite key with [bundle.ErrKey], because every holder of the
// device token holds that key's secret.
func VerifyDeviceJoin(ctx context.Context, v sigdoc.Verifier, verified VerifiedInvite, payload []byte, sigs [][]byte) (DeviceJoin, error) {
	j, err := verifyJoin(ctx, v, verified, deviceJoin, DecodeDeviceJoin, payload, sigs)
	if err != nil {
		return DeviceJoin{}, err
	}
	if names.SameKey(j.ReadKey, verified.core().InviteKey) {
		return DeviceJoin{}, refuse(bundle.ErrKey, "the read key of the device is the invite key, whose secret is in the device token")
	}
	return j, nil
}
