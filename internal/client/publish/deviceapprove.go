package publish

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	// ErrDeviceRefused is a join whose keys the head that verified it does not take. It wraps the policy's own refusal, and
	// [Approval.Close] cancels the invite, because the invite takes 1 join.
	ErrDeviceRefused = errors.New("the device's join does not fit the policy that this device follows, so nothing was revealed or asked and the invite is cancelled")

	// ErrHelperQuorum is a device whose admin key a signer helper holds, at an admin threshold above 1. A helper signs only a
	// publish that 1 admin key may sign, so the reveal that leads to the device's publish is not sent.
	ErrHelperQuorum = errors.New("a signer helper signs only a publish that 1 admin key may sign, and your policy needs more, so this device can't approve a device invite until a helper can co-sign a publish that needs more (access#801). An owner device whose admin key tilism holds can approve it")
)

// deviceRules has no files that hold a label, because a device's keys enter the policy only through the publish of the verified
// head. The head's room for the label is [checkDeviceJoin]'s at step 7, and the helper is asked before each `open-seal`.
var deviceRules = flowRules{valid: validDeviceLabel, fits: checkDeviceJoin, beforeReveal: refuseHelperQuorum, expect: expectDevice, words: deviceFlowWords}

var deviceFlowWords = flowWords{
	party:    "new device",
	add:      "tilism device add",
	approve:  "tilism device approve",
	revoke:   "tilism key revoke",
	noPolicy: "an invite names a device that your policy will hold",
	cancel:   func(label string) string { return "tilism device approve " + label + " --cancel" },
	cancelOne: func(label string) string {
		return "tilism device approve " + label + " --cancel, then run tilism device add " + label + " again"
	},
	cancelEach: func(label string) string {
		return "tilism device approve " + label + " --invite-id ID --cancel for each open invite, then run tilism device add " + label + " again"
	},
}

// DeviceApproval is the approval of the device invite whose ID is want.InviteID, for the device that the owner calls label.
// Before anything is read of the invite, it refuses only a label that is no account name ([UsageError]), a device with no
// published policy, and a head that can't be followed. expires bounds only the wait for the join.
func (p Publisher) DeviceApproval(ctx context.Context, label string, want join.Want, expires time.Time) (*Approval, error) {
	a, err := p.newApproval(label, deviceRules)
	if err != nil {
		return nil, err
	}
	if err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error { return a.open(ctx, paths, s) }); err != nil {
		return nil, err
	}
	a.id = want.InviteID
	a.want = want
	a.want.Tenant, a.want.Label = a.sess.tenant, label
	a.expires = earliest(expires, p.Admin.Now().Add(agentdoc.MaxInviteLife*time.Second))
	return a, nil
}

// validDeviceLabel refuses a label outside the account name grammar as a [UsageError].
func validDeviceLabel(label string) error {
	if !names.ValidAccount(label) {
		return &UsageError{fmt.Errorf("%s is not a device label", canon.Quote([]byte(label)))}
	}
	return nil
}

// checkDeviceJoin checks the keys of the verified join against this run's head, including the head's room for the join's
// label. So a label that another device took after the invite was made is a refused join, and no refusal before the invite.
func checkDeviceJoin(head policydoc.Parsed, joined *join.Joined) error {
	device, err := agentdoc.DecodeDeviceJoin(joined.Document())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceRefused, err)
	}
	if err := head.CheckDevice(joined.Label(), device.Key, device.ReadKey, device.SealKey); err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceRefused, err)
	}
	return nil
}

// expectDevice binds the code to the join's admin key and to the hash of the head that this run verified, so that an
// approver on another head than the new device's token names shows a code that does not match.
func expectDevice(joined *join.Joined, device string, nonce []byte, head policydoc.Parsed) (*join.Expected, error) {
	return joined.ExpectDevice(device, nonce, head.Hash())
}

// HeadMoved is that the head that this run follows is not the head that the invite's seal was made under, so the code that the
// new device shows will not match. It is no refusal of the join: the caller warns the owner before [Approval.Reveal].
func (r *Approval) HeadMoved(opened *Opened) bool {
	return opened.sealVersion != r.head.Doc().Version
}

// refuseHelperQuorum is [ErrHelperQuorum] for a device whose admin key a signer helper holds, at a head whose admin threshold
// is above 1, and nil otherwise. It runs before the reveal, so [Approval.Reveal] sends no reveal that leads to a publish
// which such a device can't sign its part of.
func refuseHelperQuorum(head policydoc.Parsed, state keys.State) error {
	if threshold := head.Doc().AdminThreshold; threshold > 1 && state.HelperSignsAlone() {
		return fmt.Errorf("%w. Your policy needs %d admin keys to sign a change", ErrHelperQuorum, threshold)
	}
	return nil
}
