package policydoc

import (
	"crypto/elliptic"
	"errors"
	"fmt"
	"testing"
)

func TestCheckDeviceHoldsANewDeviceToTheRoomAndTheKeyRulesOfTheHead(t *testing.T) {
	full := func(d *Doc) {
		var keys []AdminKey
		for i := range 16 {
			keys = append(keys, AdminKey{Key: keyN(100 + i), Label: fmt.Sprintf("device-%d", i), Kind: "software"})
		}
		d.AdminKeys = NewList(keys...)
		d.ReadKeys = NewList(ReadKey{Key: p384N(4), Device: "device-0", SealKey: sealKeyN(1)})
	}
	ownLine, ownPoint := otherKey(t, elliptic.P256())
	for _, row := range []struct {
		name                         string
		edit                         func(*Doc)
		label, key, readKey, sealKey string
		want                         error
	}{
		{"a device with a seal key", nil, "tablet", keyN(30), p384N(31), sealKeyN(2), nil},
		{"a device with no seal key", nil, "tablet", keyN(30), p384N(31), "", nil},
		{"a head with 16 admin keys", full, "tablet", keyN(30), p384N(31), sealKeyN(2), ErrLimit},
		{"a label that no admin key has, outside the grammar", nil, "Tablet", keyN(30), p384N(31), "", ErrName},
		{"a label that an admin key has", nil, "phone", keyN(30), p384N(31), "", ErrInvalid},
		{"an admin key that the head holds", nil, "tablet", keyN(1), p384N(31), "", ErrKey},
		{"a read key that the head holds in another role", nil, "tablet", keyN(30), p384N(8), "", ErrKey},
		{"a read key that is the admin key", nil, "tablet", p384N(30), p384N(30), "", ErrKey},
		{"a seal key that another read key holds", nil, "tablet", keyN(30), p384N(31), sealKeyN(1), ErrKey},
		{"a seal key that is the point of the device's own read key", nil, "tablet", keyN(30), ownLine, ownPoint, ErrKey},
	} {
		t.Run(row.name, func(t *testing.T) {
			d := baseDoc()
			if row.edit != nil {
				row.edit(&d)
			}
			head := parsed(t, d, []int{1, 2, 3}, []int{1, 2})
			if err := head.CheckDevice(row.label, row.key, row.readKey, row.sealKey); !errors.Is(err, row.want) {
				t.Errorf("got %v, want %v", err, row.want)
			}
		})
	}
}
