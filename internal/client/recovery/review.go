package recovery

import (
	"fmt"
	"io"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
)

const (
	maxShownSteps  = 20
	maxShownWidens = 50
)

// Ask puts question to the owner and returns the answer, which is yes when the owner gives none.
type Ask func(question string) (bool, error)

type Limits struct {
	// Spare are key lines that are never offered: the keys that this device uses, and the keys that the removal drops
	// already.
	Spare []string
	// AdminRoom is how many admin keys the answers may drop: what is left over the threshold that the change needs, once the
	// lost key and the keys already being revoked are counted out. A removal must always be possible, so the keys past it
	// are not offered.
	AdminRoom int
}

// Review shows the owner, in 1 document written to out, the versions since the anchor and each key that only the lost key's
// versions added ([History.Tainted]) other than a recovery key of the head ([History.Kept]), and asks about each with ask,
// which is yes by default. It returns the keys that the owner chose to drop and changes nothing; the widenings are listed
// and not undone.
func Review(out io.Writer, ask Ask, lost string, h History, lim Limits) ([]Key, error) {
	offered, kept := split(h.Tainted(lost), lim.Spare, h.recovery)
	if _, err := io.WriteString(out, document(h, lost, len(offered)+len(kept))); err != nil {
		return nil, err
	}
	var chosen []Key
	dropped := 0
	for _, k := range offered {
		if k.Kind == Admin && dropped >= lim.AdminRoom {
			if _, err := fmt.Fprintf(out, "The %s stays, because a change needs more admin keys than would be left without it. Revoke it with its own tilism key revoke.\n", k); err != nil {
				return nil, err
			}
			continue
		}
		yes, err := ask(fmt.Sprintf("Drop the %s, which only %s's versions added?", k, canon.Quote([]byte(labelOf(h, lost)))))
		if err != nil {
			return nil, err
		}
		if !yes {
			continue
		}
		chosen = append(chosen, k)
		if k.Kind == Admin {
			dropped++
		}
	}
	return chosen, nil
}

// Kept are the recovery keys of the head that only the lost key's versions added, which [Review] does not ask about because no
// record may revoke a recovery key. They stay tainted all the same, so that they vouch for no pin ([History.Tainted]).
func (h History) Kept(lost string) []Key {
	_, kept := split(h.Tainted(lost), nil, h.recovery)
	return kept
}

// split divides keys, other than spare, into the keys that the review offers and the admin keys whose identity recovery
// holds, which are kept ([History.Kept]).
func split(keys []Key, spare []string, recovery map[string]bool) (offered, kept []Key) {
	for _, k := range keys {
		switch {
		case containsSecret(spare, k.Line):
		case recovery[k.id()]:
			kept = append(kept, k)
		default:
			offered = append(offered, k)
		}
	}
	return offered, kept
}

func containsSecret(lines []string, line string) bool {
	for _, l := range lines {
		if secretOf(l) == secretOf(line) {
			return true
		}
	}
	return false
}

func labelOf(h History, lost string) string {
	for _, k := range h.head {
		if k.Kind == Admin && names.SameKey(k.Line, lost) {
			return k.Name
		}
	}
	return fingerprint(lost)
}

// String names a key by its role, the name that the policy gives it and its fingerprint. A break-glass key has no name, so its
// fingerprint alone names it.
func (k Key) String() string {
	role := "admin key"
	switch k.Kind {
	case Read:
		role = "read key of the device"
	case Agent:
		role = "key of the agent"
	case BreakGlass:
		return fmt.Sprintf("break-glass key (%s)", fingerprint(k.Line))
	case Admin:
	}
	return fmt.Sprintf("%s %s (%s)", role, canon.Quote([]byte(k.Name)), fingerprint(k.Line))
}

// document is the text that Review shows before it asks anything. It says that none was added only when found is 0.
func document(h History, lost string, found int) string {
	var b strings.Builder
	label := canon.Quote([]byte(labelOf(h, lost)))
	held := canon.Quote([]byte(h.Held.Label))
	fmt.Fprintf(&b, "Reviewing what %s changed. The newest key list that %s signed names version %d, and the head is version %d.\n", label, held, h.Anchor, h.Head)
	shown := h.Steps
	if len(shown) > maxShownSteps {
		fmt.Fprintf(&b, "  %d earlier versions are not listed.\n", len(shown)-maxShownSteps)
		shown = shown[len(shown)-maxShownSteps:]
	}
	for _, st := range shown {
		fmt.Fprintf(&b, "  version %d, signed by %s\n", st.Version, signers(st))
	}
	if h.Cut {
		fmt.Fprintf(&b, "There are more versions than the %d that this review reads, so it can't tell which keys %s added alone, and it offers every key that the head holds and version %d did not, other than a recovery key of the head.\n", MaxSteps, label, h.Anchor)
	}
	writeWidenings(&b, label, h.fold(Key{Kind: Admin, Line: lost}.id()).signed)
	fmt.Fprintf(&b, "This removes the key %s from your account.\n", label)
	if found == 0 {
		fmt.Fprintf(&b, "No admin key, read key, break-glass key or agent was added only by the versions that %s signed, so nothing else is dropped.\n", label)
	}
	return b.String()
}

func writeWidenings(b *strings.Builder, label string, steps []Step) {
	listed, more := 0, 0
	for _, st := range steps {
		for _, w := range st.Widens {
			if listed == maxShownWidens {
				more++
				continue
			}
			if listed == 0 {
				fmt.Fprintf(b, "The versions that %s, or a key that only its versions added, signed widened access, which stays as it is:\n", label)
			}
			fmt.Fprintf(b, "  version %d, signed by %s: %s\n", st.Version, signers(st), w)
			listed++
		}
		more += st.MoreWidens
	}
	if more > 0 {
		fmt.Fprintf(b, "  and %d more widenings that are not listed.\n", more)
	}
}

func signers(st Step) string {
	labels := make([]string, 0, len(st.Signers))
	for _, s := range st.Signers {
		labels = append(labels, canon.Quote([]byte(s.Label)))
	}
	return strings.Join(labels, ", ")
}
