package policydoc

import (
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// CheckDeviceRoom says whether the head has room for a new device that goes by label. A head with [bundle.MaxAdminKeys]
// admin keys is [ErrLimit], checked first, a label outside the account name grammar is [ErrName], and a label that an
// admin key of the head has is [ErrInvalid]. It panics on the zero Parsed.
func (p Parsed) CheckDeviceRoom(label string) error {
	d := p.Doc()
	switch {
	case d.AdminKeys.Len() >= bundle.MaxAdminKeys:
		return refuse(ErrLimit, "the head has %d admin keys, which is the most that a policy holds", d.AdminKeys.Len())
	case !names.ValidAccount(label):
		return refuse(ErrName, "label %s", quote(label))
	}
	for _, k := range d.AdminKeys.All() {
		if k.Label == label {
			return refuse(ErrInvalid, "an admin key of the head already has the label %s", quote(label))
		}
	}
	return nil
}

// CheckDevice says whether the device that goes by label, with admin key key, read key readKey and seal key sealKey, fits the
// head, and runs after [Parsed.CheckDeviceRoom]. A key in 2 places, a seal key that another read key has or that is the point
// of a P-256 key of the head or device, or a misspelt key line or seal key is [ErrKey]. sealKey is "" for a device that has
// none.
func (p Parsed) CheckDevice(label, key, readKey, sealKey string) error {
	if err := p.CheckDeviceRoom(label); err != nil {
		return err
	}
	d := p.Doc()
	// Kind stays empty, so d is no valid Doc and must not leave this function: the only rule run on it, checker.keys,
	// reads a key's lines and never its kind.
	d.AdminKeys = withItem(d.AdminKeys, AdminKey{Key: key, Label: label})
	d.ReadKeys = withItem(d.ReadKeys, ReadKey{Key: readKey, Device: label, SealKey: sealKey})
	return (&checker{d: &d}).keys()
}

func withItem[T any](l List[T], x T) List[T] {
	items := make([]T, 0, l.Len()+1)
	for _, v := range l.All() {
		items = append(items, v)
	}
	return NewList(append(items, x)...)
}
