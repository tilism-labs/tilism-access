package helper

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

type action int

const (
	added action = iota
	removed
	changed
	flagged
)

var actionWords = [...]string{"added", "removed", "changed", "flagged"}

type notePlace int

const (
	inList notePlace = iota
	inSentence
	inRecovery
)

type reportRow struct {
	kind         int
	act          action
	label, value string
}

type reportNote struct {
	kind, keys int
	act        action
	text       string
	place      notePlace
}

type report struct {
	nouns      []string
	namesAdded func(kind int) bool
	// namesRemoved is nil for a document whose sentence names no key that it removes.
	namesRemoved func(kind int) bool
	rows         []reportRow
	notes        []reportNote
}

func (r *report) push(k int, a action, label, value string) {
	r.rows = append(r.rows, reportRow{k, a, label, value})
}

func (r *report) note(k int, a action, text string) { r.noteKeys(k, a, 1, text) }

func (r *report) noteKeys(k int, a action, keys int, text string) {
	r.notes = append(r.notes, reportNote{k, keys, a, text, inList})
}

func (r *report) tell(k int, a action, text string) {
	r.notes = append(r.notes, reportNote{k, 0, a, text, inSentence})
}

func (r *report) nameKey(k int, a action, label, line string) {
	if (a == added && r.namesAdded(k)) || (a == removed && r.namesRemoved != nil && r.namesRemoved(k)) {
		r.note(k, a, label+" "+fp(line))
	}
}

func (r *report) pushKey(k int, a action, label, line, value string) {
	r.push(k, a, label, value)
	r.nameKey(k, a, label, line)
}

func (r *report) nameKeyChanges(k int, label string, was, now []string) {
	for a, sides := range [][2][]string{{now, was}, {was, now}} {
		known := map[string]bool{}
		for _, l := range sides[1] {
			known[secret(l)] = true
		}
		for _, l := range sides[0] {
			if !known[secret(l)] {
				known[secret(l)] = true
				r.nameKey(k, action(a), label, l)
			}
		}
	}
}

func pushNumber(r *report, k int, label string, was, now uint64) {
	w, n := strconv.FormatUint(was, 10), strconv.FormatUint(now, 10)
	switch {
	case was == now:
	case was == 0:
		r.push(k, added, label, n)
	case now == 0:
		r.push(k, removed, label, w)
	default:
		r.push(k, changed, label, w+" to "+n)
	}
}

func pushRecovery(r *report, k int, was, now []string) {
	wr, nr := byWire(was), byWire(now)
	add, gone, _ := delta(wr, nr)
	for a, ids := range [][]string{add, gone} {
		for _, id := range ids {
			l := cmp.Or(nr[id], wr[id])
			r.push(k, action(a), "recovery key", keyText(l))
			r.notes = append(r.notes, reportNote{k, 1, action(a), "recovery key " + fp(l), inRecovery})
		}
	}
}

func (r *report) sort() {
	slices.SortStableFunc(r.rows, func(a, b reportRow) int { return cmp.Compare(a.kind, b.kind) })
	slices.SortStableFunc(r.notes, func(a, b reportNote) int { return cmp.Compare(a.kind, b.kind) })
}

func (r *report) isEmpty() bool {
	return !slices.ContainsFunc(r.rows, func(w reportRow) bool { return w.act != flagged })
}

func (r *report) texts(a action, places ...notePlace) (out []string) {
	for _, n := range r.notes {
		if n.act == a && slices.Contains(places, n.place) {
			out = append(out, n.text)
		}
	}
	return out
}

func (r *report) notedKeys(a action) (n int) {
	for _, x := range r.notes {
		if x.act == a && x.place != inSentence {
			n += x.keys
		}
	}
	return n
}

func (r *report) told(a action) string {
	var b strings.Builder
	for _, s := range r.texts(a, inSentence) {
		b.WriteString(" " + s)
	}
	return b.String()
}

func (r *report) naming(a action, start, end string) string {
	if items := r.texts(a, inList); len(items) > 0 {
		return start + sentenceList(items) + end
	}
	return ""
}

func (r *report) recovery() string {
	var clauses []string
	for _, c := range []struct {
		a    action
		verb string
	}{{added, "adds "}, {removed, "removes "}} {
		if keys := r.texts(c.a, inRecovery); len(keys) > 0 {
			clauses = append(clauses, c.verb+sentenceList(keys))
		}
	}
	if len(clauses) == 0 {
		return ""
	}
	return " This change of the recovery keys needs a recovery key's signature: it " + sentenceList(clauses) + "."
}

func (r *report) clauses() []string {
	counts := map[int][3]int{}
	for _, w := range r.rows {
		if w.act != flagged {
			n := counts[w.kind]
			n[w.act]++
			counts[w.kind] = n
		}
	}
	out := make([]string, 0, len(counts))
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		var parts []string
		for a, n := range counts[k] {
			if n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, actionWords[a]))
			}
		}
		out = append(out, r.nouns[k]+" ("+strings.Join(parts, ", ")+")")
	}
	return out
}

func (r *report) details() []detail {
	out := make([]detail, 0, len(r.rows))
	for _, w := range r.rows {
		out = append(out, detail{w.label, actionWords[w.act] + " " + w.value})
	}
	return out
}

type shown[T any] struct {
	show   func(T) string
	differ func(was, now T) []string
}

func (s shown[T]) nowDiffering(was, now T) string {
	if d := s.differ(was, now); len(d) > 0 {
		return s.show(now) + ", and differs in " + strings.Join(d, ", ")
	}
	return ""
}

// pushNamed reports the items of 2 sets by name: each added, then each removed, then each that differs.
func pushNamed[T any](r *report, k int, label string, was, now map[string]T, s shown[T]) {
	add, gone, kept := delta(was, now)
	for _, n := range add {
		r.push(k, added, label, escape(n)+": "+s.show(now[n]))
	}
	for _, n := range gone {
		r.push(k, removed, label, escape(n))
	}
	for _, n := range kept {
		if v := s.nowDiffering(was[n], now[n]); v != "" {
			r.push(k, changed, label, escape(n)+" is now "+v)
		}
	}
}

func pushSingle[T any](r *report, k int, label string, was T, wasOK bool, now T, nowOK bool, s shown[T]) {
	switch {
	case !wasOK && nowOK:
		r.push(k, added, label, s.show(now))
	case wasOK && !nowOK:
		r.push(k, removed, label, s.show(was))
	case wasOK && nowOK && len(s.differ(was, now)) > 0:
		r.push(k, changed, label, "now "+s.show(now)+", and was "+s.show(was))
	}
}

func delta[T any](was, now map[string]T) (add, gone, kept []string) {
	for n := range now {
		if _, ok := was[n]; ok {
			kept = append(kept, n)
		} else {
			add = append(add, n)
		}
	}
	for n := range was {
		if _, ok := now[n]; !ok {
			gone = append(gone, n)
		}
	}
	slices.Sort(add)
	slices.Sort(gone)
	slices.Sort(kept)
	return add, gone, kept
}

func byName[T any](e canon.Entries[T]) map[string]T {
	m := make(map[string]T, e.Len())
	for x := range e.All() {
		m[x.Name] = x.Value
	}
	return m
}

func items[T any](l canon.List[T]) []T {
	out := make([]T, 0, l.Len())
	for _, x := range l.All() {
		out = append(out, x)
	}
	return out
}

// bySecret is items by the secret of the key that each holds, so that a key and its FIDO twin are 1.
func bySecret[T any](l []T, key func(T) string) map[string]T {
	m := make(map[string]T, len(l))
	for _, x := range l {
		m[secret(key(x))] = x
	}
	return m
}

func byWire(lines []string) map[string]string {
	m := make(map[string]string, len(lines))
	for _, l := range lines {
		m[wire(l)] = l
	}
	return m
}

func sameLine(l string) string { return l }

type diff struct {
	name    string
	differs bool
}

func differing(fields ...diff) []string {
	var out []string
	for _, f := range fields {
		if f.differs {
			out = append(out, f.name)
		}
	}
	return out
}

func fieldsText(pairs ...string) string {
	parts := make([]string, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, pairs[i]+" "+pairs[i+1])
	}
	return strings.Join(parts, ", ")
}

func parsedKey(line string) ssh.PublicKey {
	k, err := names.KeyLine(line)
	if err != nil {
		panic("helper: a parsed document holds a key line that does not parse: " + err.Error())
	}
	return k
}

// secret is the secret that line holds, which sorts Ed25519 keys first, then ECDSA keys by curve, then the rest.
func secret(line string) string {
	id := sshsig.SecretID(parsedKey(line))
	switch {
	case strings.HasPrefix(id, "ed25519:"):
		return "0" + id
	case strings.HasPrefix(id, "ecdsa:"):
		return "1" + id
	}
	return "2" + id
}
func wire(line string) string { return string(parsedKey(line).Marshal()) }
func fp(line string) string   { return fingerprint(parsedKey(line)) }

func keyText(line string) string {
	k := parsedKey(line)
	s := fingerprint(k) + " (" + k.Type()
	if f := strings.SplitN(line, " ", 3); len(f) == 3 && f[2] != "" {
		s += ", comment " + quoted(f[2])
	}
	return s + ")"
}

func sealFingerprint(seal string) string {
	k, err := names.SealKey(seal)
	if err != nil {
		panic("helper: a parsed document holds a seal key that does not parse: " + err.Error())
	}
	sum := sha256.Sum256(k.Bytes())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func listOr(items []string, none string) string {
	if len(items) == 0 {
		return none
	}
	return strings.Join(items, ", ")
}
