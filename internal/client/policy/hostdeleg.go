package policy

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// ErrHostDelegation is a policy that carries a delegation that a host holds, which this device can't vouch for
// ([CheckHostDelegations]).
var ErrHostDelegation = errors.New("policy: this device can't vouch for a delegation that a host holds")

// CheckHostDelegations holds every delegation of next that names a host to the key that recorded holds for that host, before
// anything is signed. With no record, the delegation and the host's entry must match the head's byte for byte, so a device
// can't move the key to another machine. An encode error is returned as it is and is no [ErrHostDelegation].
func CheckHostDelegations(head, next policydoc.Doc, recorded map[string]ssh.PublicKey) error {
	for e := range next.Delegations.All() {
		if e.Value.Host == "" {
			continue
		}
		var err error
		if key := recorded[e.Value.Host]; key != nil {
			err = checkRecordedKey(e.Name, e.Value, key)
		} else {
			err = checkCarriedForward(head, next, e.Name, e.Value.Host)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func checkRecordedKey(id string, d policydoc.Delegation, recorded ssh.PublicKey) error {
	if d.Keys.Len() == 1 {
		if key, err := names.KeyLine(d.Keys.At(0)); err == nil && bytes.Equal(key.Marshal(), recorded.Marshal()) {
			return nil
		}
	}
	return fmt.Errorf("%w: the delegation %s gives host %s the key %s, and this device recorded %s's delegate key as %s. Run tilism host add %s again, or write that key in policy.yaml",
		ErrHostDelegation, Verbatim(id), Verbatim(d.Host), fingerprints(d.Keys), Verbatim(d.Host), ssh.FingerprintSHA256(recorded), Verbatim(d.Host))
}

func checkCarriedForward(head, next policydoc.Doc, id, host string) error {
	delegation, err := sameEntry(head.Delegations, next.Delegations, id)
	if err != nil {
		return err
	}
	entry, err := sameEntry(head.Hosts, next.Hosts, host)
	if err != nil {
		return err
	}
	if delegation && entry {
		return nil
	}
	return fmt.Errorf("%w: this device has no record of host %s's delegate key, so it publishes the delegation %s only as the published policy holds it, with host %s unchanged. Publish this from the device that ran tilism host add %s, or remove the delegation",
		ErrHostDelegation, Verbatim(host), Verbatim(id), Verbatim(host), Verbatim(host))
}

func sameEntry[V any](was, now canon.Entries[V], name string) (bool, error) {
	a, ok := was.Get(name)
	if !ok {
		return false, nil
	}
	b, ok := now.Get(name)
	if !ok {
		return false, nil
	}
	x, err := canon.Encode(a)
	if err != nil {
		return false, err
	}
	y, err := canon.Encode(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(x, y), nil
}
