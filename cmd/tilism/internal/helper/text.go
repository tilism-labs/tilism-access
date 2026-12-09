package helper

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// escape makes text printable ASCII: a backslash is doubled and any other character is written as \u{XXXX}.

func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
	}
	return b.String()
}

func sentenceList(items []string) string {
	switch len(items) {
	case 0:
		return "none"
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func counted(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(n) + " " + plural
}

// maxSeconds is the last second of the year 9999, past which a time is shown in seconds.
const maxSeconds = 253_402_300_799

func moment(seconds int64) string {
	switch {
	case seconds < 0:
		return fmt.Sprintf("%d s before 1970", -seconds)
	case seconds > maxSeconds:
		return fmt.Sprintf("%d s after 1970, past the year 9999", seconds)
	}
	return time.Unix(seconds, 0).UTC().Format("2006-01-02 15:04:05") + " UTC"
}

func duration(seconds uint64) string {
	var parts []string
	for _, u := range []struct {
		size uint64
		name string
	}{{86_400, "day"}, {3600, "hour"}, {60, "minute"}, {1, "second"}} {
		if n := seconds / u.size; n > 0 {
			parts = append(parts, counted(int(n), u.name, u.name+"s")) //nolint:gosec // G115: n is at most 2^64 / 86,400, below 2^63
		}
		seconds %= u.size
	}
	return strings.Join(parts, " ")
}

func fingerprint(k ssh.PublicKey) string { return escape(ssh.FingerprintSHA256(k)) }

func keyName(k ssh.PublicKey, head *policydoc.Doc) (name string, byFingerprint bool) {
	if head != nil {
		for _, a := range head.AdminKeys.All() {
			if names.LineIsKey(a.Key, k) {
				return escape(a.Label) + "'s admin key", false
			}
		}
		for e := range head.Agents.All() {
			if names.LineIsKey(e.Value.Key, k) {
				return escape(e.Name) + "'s key", false
			}
		}
		for e := range head.Delegations.All() {
			for _, line := range e.Value.Keys.All() {
				if names.LineIsKey(line, k) {
					return escape(e.Name) + "'s key " + fingerprint(k), true
				}
			}
		}
		if head.NarrowingKey != "" && names.LineIsKey(head.NarrowingKey, k) {
			return "the narrowing key", false
		}
		for _, r := range head.ReadKeys.All() {
			if names.LineIsKey(r.Key, k) {
				return escape(r.Device) + "'s read key", false
			}
		}
		if head.RoutineCA != "" && names.LineIsKey(head.RoutineCA, k) {
			return "the routine CA", false
		}
	}
	return "the key " + fingerprint(k), true
}

type class int

const (
	widens class = iota
	narrows
	neutral
)

type headline struct {
	field, subject string
	place          int
	class          class
	mayFold        bool
	line           string
}

func newHeadline(field, subject string, place int, c class, line string) headline {
	return headline{field: field, subject: subject, place: place, class: c, mayFold: c == narrows, line: line}
}

func (h headline) byPlace(o headline) int {
	return cmp.Or(cmp.Compare(h.field, o.field), cmp.Compare(h.subject, o.subject), cmp.Compare(h.place, o.place))
}

type dropLine struct {
	class  class
	line   string
	reason string
}

const (
	shownNarrowing = 4
	foldsAtLeast   = 2
	nothing        = "This changes nothing that anyone can do"
	reasonLimit    = 120
	cut            = " [...]"
)

// order is the order of headlines: item 1 first, then each document's lines by place, with the narrowing lines past the
// first 4 folded when at least 2 would fold. The reason it returns is the first widening line made into a reason, or
// the first line.
func order(item1 []dropLine, documents ...[]headline) (lines []string, reason string) {
	var all []headline
	for _, d := range documents {
		d = slices.Clone(d)
		slices.SortStableFunc(d, headline.byPlace)
		all = append(all, d...)
	}
	var pool []int
	for i, h := range all {
		if h.mayFold {
			pool = append(pool, i)
		}
	}
	slices.SortStableFunc(pool, func(a, b int) int {
		return cmp.Or(all[a].byPlace(all[b]), cmp.Compare(all[a].line, all[b].line))
	})
	folded := map[int]bool{}
	if len(pool) >= shownNarrowing+foldsAtLeast {
		for _, i := range pool[shownNarrowing:] {
			folded[i] = true
		}
	}
	lead, found := "", false
	for _, d := range item1 {
		lines = append(lines, d.line)
		if !found && d.class == widens {
			lead, found = cmp.Or(d.reason, d.line), true
		}
	}
	for i, h := range all {
		if folded[i] {
			continue
		}
		lines = append(lines, h.line)
		if !found && h.class == widens {
			lead, found = h.line, true
		}
	}
	if len(folded) > 0 {
		lines = append(lines, fmt.Sprintf("and %d more narrowing changes", len(folded)))
	}
	if len(lines) == 0 {
		lines = []string{nothing}
	}
	if !found {
		lead = lines[0]
	}
	return lines, reasonOf(lead, len(lines))
}

// reasonOf makes line the reason of an approval: lower case first, no full stop, at most 120 characters cut at a word.
// A line that can't be one gives "approve N changes".
func reasonOf(line string, count int) string {
	fallback := "approve " + counted(count, "change", "changes")
	line = strings.TrimSuffix(line, ".")
	if line == "" {
		return fallback
	}
	phrase := strings.ToLower(line[:1]) + line[1:]
	if phrase[0] < 'a' || phrase[0] > 'z' || strings.HasSuffix(phrase, ".") {
		return fallback
	}
	if len(phrase) <= reasonLimit {
		return phrase
	}
	room := phrase[:reasonLimit-len(cut)+1]
	end := strings.LastIndexByte(room, ' ')
	if end < 0 {
		return fallback
	}
	return phrase[:end] + cut
}

func storedPolicy(h *head) (*policydoc.Doc, error) {
	if h == nil {
		return nil, nil
	}
	return openPolicy(*h)
}

// openPolicy opens a stored baseline: its bytes are the hash it was stored under, it parses as a policy, and its
// version is the one stored.
func openPolicy(h head) (*policydoc.Doc, error) {
	if sha256.Sum256(h.Document) != h.Hash {
		return nil, refuse(toSignAnswer, "the stored policy is refused: its bytes are not its hash")
	}
	d, err := policydoc.ParseDraft(h.Document)
	if err != nil {
		return nil, refuse(toSignAnswer, "the stored policy is refused: %v", err)
	}
	doc := d.DraftDoc()
	if doc.Version != h.Version {
		return nil, refuse(toSignAnswer, "the stored policy is refused: it is not the version stored")
	}
	return &doc, nil
}
