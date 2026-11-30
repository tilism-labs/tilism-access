package verify

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// ErrSafetyNet is a record that the host does not keep because its room, or the host, would pass the safety net. The
// reason also wraps [bundle.ErrCap], which says which limit.
var ErrSafetyNet = errors.New("verify: the host's safety net holds nothing more")

type copyKept struct {
	bundle.Kept
	parsed      bool
	namespace   string
	quarantined bool
	spent       bool
	exempt      bool
}

func (c copyKept) counts() bool { return !c.quarantined && !c.spent }

// kind orders the copies of a record: a copy that parses above a quarantined one, above an inert one, which revokes
// nothing.
func (c copyKept) kind() int {
	switch {
	case c.parsed:
		return 2
	case c.quarantined:
		return 1
	}
	return 0
}

// rank orders 2 copies of 1 record: positive when c ranks above o, negative when below, and 0 on a tie. A copy of a higher
// kind ranks above every copy of a lower one, and among copies of 1 kind the one with more signers ranks above.
func (c copyKept) rank(o copyKept) int {
	return cmp.Or(cmp.Compare(c.kind(), o.kind()), cmp.Compare(c.Signers, o.Signers))
}

// beats is whether the net counts c over o: the higher rank, then the lower namespace, then the lower room, bytewise, so
// that the verdicts do not depend on the order of the round.
func (c copyKept) beats(o copyKept) bool {
	return cmp.Or(c.rank(o), cmp.Compare(o.namespace, c.namespace), cmp.Compare(o.Rev.Role, c.Rev.Role)) > 0
}

type netCandidate struct {
	at      []int
	counted int
	k       copyKept
}

// holdToNet judges the records of round at the indices kept against the host's safety net, in record-ID order so that the
// verdicts do not depend on the order of the round. Each record that the net refuses becomes a Refused verdict that keeps
// nothing, which wraps [ErrSafetyNet] and [bundle.ErrCap]. An error is a check that could not run.
func holdToNet(g, floored bundle.Grants, held iter.Seq2[bundle.Stored, error], round []Signed, verdicts []RecordVerdict, kept, declined []int, now time.Time) error {
	inert := bundle.InertKeptFor(g)
	byID := make(map[string]*netCandidate, len(kept))
	declinedBy := make(map[string]int, len(declined))
	for _, i := range declined {
		declinedBy[bundle.RecordID(round[i].Raw)] = i
	}
	for _, i := range kept {
		id := bundle.RecordID(round[i].Raw)
		if d, declinedID := declinedBy[id]; declinedID {
			verdicts[i] = RecordVerdict{Verdict: verdicts[d].Verdict}
			continue
		}
		k, err := keptOf(inert, bundle.Stored{
			ID: id, Namespace: verdicts[i].Namespace, Signers: verdicts[i].Signers,
			Load: func() ([]byte, error) { return round[i].Raw, nil },
		})
		if err != nil {
			return fmt.Errorf("verify: a record that the host keeps: %w", err)
		}
		k.exempt = verdicts[i].exempt
		c, dup := byID[k.ID]
		if !dup {
			byID[k.ID] = &netCandidate{at: []int{i}, counted: i, k: k}
			continue
		}
		c.at = append(c.at, i)
		if k.beats(c.k) {
			c.k, c.counted = k, i
		}
	}
	cands := slices.SortedFunc(maps.Values(byID), func(a, b *netCandidate) int { return cmp.Compare(a.k.ID, b.k.ID) })
	net, err := newSafetyNet(g, floored, held, inert, byID, now)
	if err != nil {
		return err
	}
	for _, c := range cands {
		kept, err := net.judge(c.k)
		switch {
		case errors.Is(err, bundle.ErrCap):
			for _, i := range c.at {
				verdicts[i] = RecordVerdict{Verdict: Verdict{Refused, fmt.Errorf("%w: %w", ErrSafetyNet, err)}}
			}
		case err != nil:
			return fmt.Errorf("verify: the safety net: %w", err)
		case !kept:
			for _, i := range c.at {
				verdicts[i] = RecordVerdict{Verdict: Verdict{Outcome: Stale}}
			}
		default:
			for _, i := range c.at {
				if i != c.counted {
					verdicts[i] = RecordVerdict{Verdict: verdicts[c.counted].Verdict}
				}
			}
		}
	}
	return nil
}

// keptOf is st as the net counts it: [bundle.KeptOf], or, for an inert copy that hashes to its ID and does not parse,
// what inert says. A copy that does not load wraps [bundle.ErrUnloadable], which the net leaves out.
func keptOf(inert func(bundle.Stored) (bundle.Kept, error), st bundle.Stored) (copyKept, error) {
	k, err := bundle.KeptOf(st)
	switch {
	case err == nil:
		return copyKept{Kept: k, parsed: true, namespace: st.Namespace}, nil
	case errors.Is(err, bundle.ErrUnloadable):
		return copyKept{}, err
	}
	k, err = inert(st)
	return copyKept{Kept: k, namespace: st.Namespace}, err
}

type safetyNet struct {
	g           bundle.Grants
	threshold   int
	held        iter.Seq2[bundle.Stored, error]
	inert       func(bundle.Stored) (bundle.Kept, error)
	now         time.Time
	tally       *bundle.Tally
	heldCopy    map[string]copyKept
	keptNow     []bundle.Kept
	keptIDs     map[string]bool
	retired     []string
	haveRetired bool
}

func newSafetyNet(g, floored bundle.Grants, held iter.Seq2[bundle.Stored, error], inert func(bundle.Stored) (bundle.Kept, error), candidates map[string]*netCandidate, now time.Time) (*safetyNet, error) {
	n := &safetyNet{
		g: g, threshold: int(floored.AdminThreshold), //nolint:gosec // G115: the threshold is at most 15
		held: held, inert: inert, now: now, tally: bundle.NewTally(g.Tenant, g.Server),
		heldCopy: map[string]copyKept{}, keptIDs: map[string]bool{},
	}
	for k, err := range n.copies() {
		if err != nil {
			return nil, fmt.Errorf("verify: records held: %w", err)
		}
		if k.counts() {
			n.tally.Add(k.Kept)
		}
		if candidates[k.ID] != nil {
			n.heldCopy[k.ID] = k
		}
	}
	return n, nil
}

func (n *safetyNet) copies() iter.Seq2[copyKept, error] {
	return func(yield func(copyKept, error) bool) {
		for st, err := range n.held {
			if err != nil {
				yield(copyKept{}, err)
				return
			}
			k, err := keptOf(n.inert, st)
			switch {
			case errors.Is(err, bundle.ErrUnloadable):
				k = copyKept{Kept: bundle.Kept{ID: st.ID}, namespace: st.Namespace, quarantined: true}
			case err != nil:
				yield(copyKept{}, err)
				return
			default:
				k.spent = bundle.Spent(k.Rev, n.now)
			}
			if !yield(k, nil) {
				return
			}
		}
	}
}

func (n *safetyNet) counted() iter.Seq2[copyKept, error] {
	return func(yield func(copyKept, error) bool) {
		for k, err := range n.copies() {
			if err == nil && !k.counts() {
				continue
			}
			if !yield(k, err) {
				return
			}
		}
	}
}

// judge is true for a candidate that the net lets the host keep, and counts it, and false, with no count, when the host's
// copy ranks no lower than the candidate. The error wraps [bundle.ErrCap] for a candidate that the net refuses.
func (n *safetyNet) judge(k copyKept) (bool, error) {
	old, replaces := n.heldCopy[k.ID]
	switch {
	case replaces && (!k.parsed || !old.parsed) && k.rank(old) <= 0:
		return false, nil
	case replaces && old.quarantined && k.exempt:
		// An exempt copy replaces a quarantined one whatever the net counts: it adds nothing to what the live generation
		// revokes, and it takes the place of a file that the host already holds.
		n.keep(k)
		return true, nil
	}
	leaves := replaces && old.counts()
	if leaves {
		n.tally.Remove(old.Kept)
	}
	err := n.tally.CheckSafetyNet(k.Kept, n.threshold)
	if errors.Is(err, bundle.ErrCap) {
		err = n.exact(k.Kept)
	}
	if err != nil {
		if leaves && errors.Is(err, bundle.ErrCap) {
			n.tally.Add(old.Kept)
		}
		return false, err
	}
	n.keep(k)
	return true, nil
}

func (n *safetyNet) keep(k copyKept) {
	n.keptNow, n.keptIDs[k.ID] = append(n.keptNow, k.Kept), true
	n.tally.Add(k.Kept)
}

func (n *safetyNet) exact(k bundle.Kept) error {
	retired, err := n.retiredIDs()
	if err != nil {
		return err
	}
	stay := func(yield func(bundle.Kept, error) bool) {
		for h, err := range n.counted() {
			if err != nil {
				yield(bundle.Kept{}, err)
				return
			}
			if _, gone := slices.BinarySearch(retired, h.ID); gone || h.ID == k.ID || n.keptIDs[h.ID] {
				continue
			}
			if !yield(h.Kept, nil) {
				return
			}
		}
		for _, p := range n.keptNow {
			if !yield(p, nil) {
				return
			}
		}
	}
	return bundle.CheckSafetyNet(stay, k, n.g.Server, n.threshold)
}

func (n *safetyNet) retiredIDs() ([]string, error) {
	if !n.haveRetired {
		set, err := bundle.DigestOf(n.g, n.held, n.now)
		if err != nil {
			return nil, fmt.Errorf("verify: records held: %w", err)
		}
		n.retired, n.haveRetired = slices.Sorted(set.Retired()), true
	}
	return n.retired, nil
}
