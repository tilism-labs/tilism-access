package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/join"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrOtherChangeWaits is a device's publish that found another change kept on this device. The run publishes nothing
// until the owner has cancelled that change.
var ErrOtherChangeWaits = errors.New("another change is kept on this device, so the device was not published")

// DevicePublished is the head that holds the device's 2 keys after [Approval.PublishDevice]: the one that the coordination
// service took from this run's send, or the one that an earlier run's kept pair made.
type DevicePublished struct {
	Head keys.Head
}

// PublishDevice publishes the device that the owner's code approved: the verified head with the device's admin key and read
// key added as 1 unit, and nothing else. It refuses a [join.Matched] of another invite or of an agent invite, and a head that
// moved since the code is [ErrHeadMoved].
func (r *Approval) PublishDevice(ctx context.Context, m join.Matched) (DevicePublished, error) {
	if m.Flow() != agentdoc.FlowDeviceInvite || m.InviteID() != r.id {
		return DevicePublished{}, errNotThisMatch
	}
	if err := checkLife(r.p.Life); err != nil {
		return DevicePublished{}, err
	}
	d, p := deviceOf(m), r.p
	p.onlyHead = r.head.Hash()
	var published DevicePublished
	err := p.Admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		var err error
		published, err = p.publishDevice(ctx, paths, s, d)
		return err
	})
	return published, err
}

// deviceOf is the keys that m's join gave its device, which are the 1 source of the keys that a device's publish carries.
func deviceOf(m join.Matched) policy.Device {
	return policy.Device{
		Admin: policydoc.AdminKey{Key: keyLine(m.Key()), Label: m.Label(), Kind: m.Kind()},
		Read:  policydoc.ReadKey{Key: m.ReadKey(), Device: m.Label(), SealKey: m.SealKey()},
	}
}

func deviceWords(d policy.Device) (string, error) {
	admin, err := names.KeyLine(d.Admin.Key)
	if err != nil {
		return "", fmt.Errorf("the device's admin key: %w", err)
	}
	read, err := names.KeyLine(d.Read.Key)
	if err != nil {
		return "", fmt.Errorf("the device's read key: %w", err)
	}
	return fmt.Sprintf("Adds the device %s, admin key %s, read key %s", d.Admin.Label, ssh.FingerprintSHA256(admin), ssh.FingerprintSHA256(read)), nil
}

func (p Publisher) publishDevice(ctx context.Context, paths localstate.Paths, s *keys.State, d policy.Device) (DevicePublished, error) {
	service, err := s.Service()
	if err != nil {
		return DevicePublished{}, err
	}
	if later, err := laterState(*s); err != nil || !later {
		return DevicePublished{}, errors.Join(errNoPolicyForDevice, err)
	}
	pl, adopted, err := p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	if adopted && err == nil && !holdsDevice(pl.head.Doc(), d) {
		// adopt removed the file of a kept change that is not the device's, so this plan can't adopt again.
		pl, _, err = p.laterPlan(ctx, paths, service, s, nil, nil, &d)
	}
	switch {
	case errors.Is(err, ErrHeadMoved):
		// laterPlan's own wrap speaks of policy.yaml and host add, which a device's owner never ran.
		return DevicePublished{}, fmt.Errorf("%w: the code was bound to an earlier policy. Run device add again, which makes a new code", ErrHeadMoved)
	case err != nil:
		return DevicePublished{}, err
	case holdsDevice(pl.head.Doc(), d):
		return DevicePublished{Head: *s.Head}, nil
	}
	file := filepath.Join(paths.Owner, localstate.PendingPublishFile)
	if err := keptDevicePair(ctx, file, pl.head.Doc(), d); err != nil {
		return DevicePublished{}, err
	}
	pub, err := p.pair(ctx, paths, file, *s, pl)
	if err != nil {
		return DevicePublished{}, err
	}
	if _, err := p.send(ctx, service, paths, s, file, pub, pl); err != nil {
		return DevicePublished{}, err
	}
	return DevicePublished{Head: *s.Head}, nil
}

func holdsDevice(head policydoc.Doc, d policy.Device) bool {
	return listHolds(head.AdminKeys, d.Admin) && listHolds(head.ReadKeys, d.Read)
}

func listHolds[T comparable](l policydoc.List[T], x T) bool {
	for _, v := range l.All() {
		if v == x {
			return true
		}
	}
	return false
}

var errNoPolicyForDevice = errors.New("this device has no published policy to add a device to")

// keptDevicePair is nil when no change is kept, or when the kept change is the head with the device d and nothing else. Any
// other change is [ErrOtherChangeWaits], whoever signed it. It decides by the policy that the change holds, not by labels,
// so that a change that gives the label to another key is another change.
func keptDevicePair(ctx context.Context, file string, head policydoc.Doc, d policy.Device) error {
	kept, err := changes.Read(ctx, file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	doc, err := kept.Doc()
	if err != nil {
		return err
	}
	switch only, err := policy.Unchanged(d.AddedTo(head), doc); {
	case err != nil:
		return err
	case !only:
		return fmt.Errorf("%w: change %s waits and is not the publish of the device %s over the current head. Run tilism change cancel %[2]s to drop it", ErrOtherChangeWaits, kept.ID(), d.Admin.Label)
	}
	return nil
}
