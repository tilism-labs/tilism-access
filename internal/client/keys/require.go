package keys

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// CoSigningRefusal is the refusal of a change that needs need of the admin keys to sign it, for a command that makes the
// change itself and can't carry it to the other keys. what names the change and starts the sentence.
func CoSigningRefusal(need int, what string) error {
	return fmt.Errorf("%s needs %d of your admin keys to sign it, and publish can't gather them until co-signing is built (#34)", what, need)
}

var ErrAllKeys = errors.New("a policy that needs all of its admin keys can never remove a lost key")

// CheckAllKeys refuses a threshold that equals the number of admin keys when there are 2 or more, because 1 lost key would
// lock such a policy for good. It is a rule of what an owner may choose, and not of what a reader accepts, so a head that
// already has such a threshold is still followed.
func CheckAllKeys(threshold, count int) error {
	if threshold == count && count >= 2 {
		return fmt.Errorf("%w: %d of %d keys would have to sign every change, so 1 lost key would lock the others out. Add a key with tilism key add, or ask for fewer with tilism key require", ErrAllKeys, threshold, count)
	}
	return nil
}

// Require asks that the next publish carry an admin threshold of n, and the owner state keeps n until a publish that holds it is accepted ([State.Accepted]). It refuses while a signed
// pair or change waits, and refuses any other threshold once the head's is over 1. When the head holds a recovery key, it tells the owner before saving that the change also needs that
// key's signature.
func (a Admin) Require(n int) error {
	return a.lockedKeyChange(func(p localstate.Paths, s *State) error {
		if !s.Published {
			return errors.New("your first policy has a threshold of 1, and the threshold changes in a policy after it. Run tilism publish first")
		}
		pubs, err := s.PublicKeys()
		if err != nil {
			return err
		}
		if err := bundle.CheckSigners(pubs, n); err != nil {
			return fmt.Errorf("a key change can't need %d of your %d admin keys: %w", n, len(pubs), err)
		}
		if err := CheckAllKeys(n, len(pubs)); err != nil {
			return err
		}
		asked := uint64(n) //nolint:gosec // G115: CheckSigners held n to 1 through 15
		if head := s.headThreshold(); head > 1 && asked != head {
			return CoSigningRefusal(int(head), "changing the admin threshold") //nolint:gosec // G115: a threshold is at most 15
		}
		// The warning comes before the save, because the saved threshold rides in every later publish until one carrying it is
		// accepted.
		if recovery := s.headRecoveryLabels(); len(recovery) > 0 && asked != s.headThreshold() {
			a.say(a.Out, "A change of the threshold needs your recovery key %s to sign it as well, so that publish keeps the change on this device, and no command adds that signature to a kept change yet (#801). Every later publish waits for it until you run tilism key require %d, which takes the change back.\n",
				strings.Join(recovery, " or "), s.headThreshold())
		}
		s.Require = asked
		if err := Save(p.Owner, *s); err != nil {
			return err
		}
		a.say(a.Out, "Your next publish asks for %d of your %d admin keys on every key change. Run tilism publish to sign it.\n", n, len(pubs))
		return nil
	})
}

func (s State) headRecoveryLabels() []string {
	var out []string
	for _, k := range s.Keys {
		if k.Kind == kindRecovery && !k.Staged && !s.IsRemoving(k.Pub) {
			out = append(out, k.Label)
		}
	}
	return out
}
