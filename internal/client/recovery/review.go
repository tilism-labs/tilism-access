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
// versions added ([History.Tainted]), and asks about each with ask, which is yes by default. It returns the keys that the
// owner chose to drop and changes nothing; the widenings are listed and not undone.
func Review(out io.Writer, ask Ask, lost string, h History, lim Limits) ([]Key, error) {
	offered := offer(h.Tainted(lost), lim.Spare)
	if _, err := io.WriteString(out, document(h, lost, len(offered))); err != nil {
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

func offer(keys []Key, spare []string) []Key {
	var out []Key
	for _, k := range keys {
		if !containsSecret(spare, k.Line) {
			out = append(out, k)
		}
	}
	return out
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

// String is how the review names a key: its role, the name that the policy gives it and its fingerprint.
func (k Key) String() string {
	role := "admin key"
	switch k.Kind {
	case Read:
		role = "read key of the device"
	case Agent:
		role = "key of the agent"
	case Admin:
	}
	return fmt.Sprintf("%s %s (%s)", role, canon.Quote([]byte(k.Name)), fingerprint(k.Line))
}

func document(h History, lost string, offered int) string {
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
		fmt.Fprintf(&b, "There are more versions than the %d that this review reads, so it can't tell which keys %s added alone, and it offers every key that the head holds and version %d did not.\n", MaxSteps, label, h.Anchor)
	}
	writeWidenings(&b, label, h.fold(Key{Kind: Admin, Line: lost}.id()).signed)
	fmt.Fprintf(&b, "This revokes the admin key %s.\n", label)
	if offered == 0 {
		fmt.Fprintf(&b, "No admin key, read key or agent was added only by the versions that %s signed, so nothing else is dropped.\n", label)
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
