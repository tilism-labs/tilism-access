package publish

import (
	"context"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// gainSealKey readies the publish that writes this device's seal key on its read key in head, made only when the file compiles
// to head's own policy so that the seal key is its only change. A helper's answer that differs from head's replaces it, and a
// seal key that this CLI holds is only ever added.
func (p Publisher) gainSealKey(ctx context.Context, paths localstate.Paths, s *keys.State, head policydoc.Doc) bool {
	if !s.GainsSealKey(head) {
		return false
	}
	// Above a threshold of 1 a seal key's publish needs the quorum. A device whose seal key this CLI holds waits only on this
	// CLI's co-signing, and a helper device stays refused because a helper signs only a pair whose `need` is 1.
	switch {
	case head.AdminThreshold > 1 && s.SealKeyByHelper():
		say(p.Admin.Err, "This device can't add its seal key to your policy yet. %s. Until then this device makes no invite.\n", keys.HelperQuorumAdvice)
		return false
	case head.AdminThreshold > 1:
		say(p.Admin.Err, "This device can't add its seal key to your policy yet, because that change needs %d of your admin keys, in a publish of its own that they sign, which waits on co-signing (access#801). Until then this device makes no invite.\n", head.AdminThreshold)
		return false
	}
	_, err := p.Admin.EnsureSealKey(ctx, paths.Owner, s, &head)
	if err := keys.Saved(p.Admin.Err, err); err != nil {
		say(p.Admin.Err, "Warning: this device could not get its seal key, so this publish has nothing to send, and the next publish tries again. Until a publish carries it, this device makes no invite: %v\n", err)
		return false
	}
	return s.SealKeyStaged(head)
}
