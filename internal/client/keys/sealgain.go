package keys

import (
	"context"
	"fmt"
	"os"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// EnsureSealKey makes a seal key for a device that has a read key and none, records it in s, saves s and reports whether it
// made one; a device whose seal key the tilism app makes gets none here. A read key under a passphrase is opened first and
// the seal key sealed under the same passphrase, because a running holder never gives it. The caller holds the owner lock.
func (a Admin) EnsureSealKey(ctx context.Context, dir string, s *State, head *policydoc.Doc) (bool, error) {
	if s.SealKey != "" || s.ReadKey == "" || !s.makesSealKey() {
		return false, nil
	}
	recorded, store, err := a.readKeyTarget(ctx, dir, *s)
	if err != nil {
		return false, err
	}
	defer keepPassphrase(store)()
	if usesHolder(store) {
		a.say(a.Err, "This device has no seal key yet, so tilism makes one and seals it under your read key's passphrase, which it asks for once.\n")
		opened, err := readKeySigner(ctx, dir, os.Geteuid(), store, false)
		if err != nil {
			return false, err
		}
		if !sameKey(keyLine(opened.PublicKey()), recorded) {
			return false, fmt.Errorf("keys: the read key file in %s is not the read key that state.json records, so no seal key was sealed under its passphrase", dir)
		}
	}
	sealKey, err := a.ensureSealKey(ctx, dir, os.Geteuid(), store, sealKeyTaken(*s, head))
	if err != nil {
		return false, err
	}
	s.SealKey = sealKey
	return true, Save(dir, *s)
}
