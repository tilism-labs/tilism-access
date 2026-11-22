package policy

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The decoder builds the file's types from yaml.Node by hand, because the library's own struct decoding accepts more than
// the file may say.

type reader struct {
	findings []Finding
	lines    map[string]int
}

func (r *reader) fail(n *yaml.Node, format string, args ...any) {
	r.findings = append(r.findings, Finding{Line: n.Line, Message: fmt.Sprintf(format, args...)})
}

// quote clips attacker text, so that a finding never grows with the file.
func quote(s string) string { return canon.Quote([]byte(s)) }

type value struct {
	r      *reader
	n      *yaml.Node
	field  string
	path   string
	absent string
}

func (v value) child(n *yaml.Node, line int, path, field, absent string) value {
	v.r.lines[path] = line
	return value{r: v.r, n: n, path: path, field: field, absent: absent}
}

var documentNames = map[string]string{"grant.ttl": "ttl_s", "grant.max": "max_s", "scope.max_ttl": "max_ttl_s"}

func (v value) fail(format string, args ...any) { v.r.fail(v.n, format, args...) }

// empty refuses a value that means nothing, such as `[]` or `0`, because the same empty value means "any" in 1 field and
// "none" in another. The finding says what leaving the field out means instead.
func (v value) empty(written string) {
	if v.absent == "" {
		v.fail("%s can't be %s", v.field, written)
		return
	}
	v.fail("%s can't be %s. Delete the key, which means %s", v.field, written, v.absent)
}

func (v value) isNull() bool { return v.n.Kind == yaml.ScalarNode && v.n.Tag == "!!null" }

func (v value) null() bool {
	if v.isNull() {
		v.empty("null, ~ or no value")
		return true
	}
	return false
}

func (v value) text() (string, bool) {
	switch {
	case v.n.Kind != yaml.ScalarNode:
		v.fail("%s must be a single value, not a list or a mapping", v.field)
	case v.n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		v.fail("%s is a block scalar. Write it on one line, plain or in quotes", v.field)
	default:
		return v.n.Value, true
	}
	return "", false
}

// str reads text, and refuses a plain scalar that YAML reads as a number, a boolean or a timestamp, saying to quote it.
func (v value) str() string {
	if v.null() {
		return ""
	}
	text, ok := v.text()
	switch {
	case !ok:
	case v.n.Tag != "!!str":
		v.fail("%s must be text, but YAML reads it as %s. Write it in quotes: %s", v.field, strings.TrimPrefix(v.n.Tag, "!!"), quote(text))
	case text == "":
		v.empty(`""`)
	default:
		return text
	}
	return ""
}

func decimal(s string) bool {
	return s != "" && (s == "0" || s[0] != '0') && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// maxSafe is the largest integer the document holds. The file refuses a larger one here, at its line, because the
// canonical encoding would refuse it without saying which field held it.
const maxSafe = canon.MaxSafeInt

func (v value) number() uint64 {
	if v.null() {
		return 0
	}
	text, ok := v.text()
	if !ok {
		return 0
	}
	n, err := strconv.ParseUint(text, 10, 64)
	switch {
	case v.n.Style != 0 || !decimal(text) || err != nil:
		v.fail("%s must be a whole number in plain decimal digits, with no sign, underscore, leading zero or quotes, such as 22", v.field)
	case n > maxSafe:
		v.fail("%s is over %d, the largest number the file holds", v.field, maxSafe)
	case n == 0:
		v.empty("0")
	default:
		return n
	}
	return 0
}

func (v value) flag() bool {
	if v.null() {
		return false
	}
	text, ok := v.text()
	switch {
	case !ok:
	case v.n.Tag == "!!bool" && text == "true":
		return true
	case text == "false":
		v.empty("false")
	default:
		v.fail("%s must be true. Delete the key for false", v.field)
	}
	return false
}

var durationUnits = []struct {
	letter  byte
	seconds uint64
}{{'d', 86400}, {'h', 3600}, {'m', 60}, {'s', 1}}

func seconds(text string) (uint64, bool) {
	if text == "" {
		return 0, false
	}
	digits, letter := text[:len(text)-1], text[len(text)-1]
	for _, u := range durationUnits {
		if u.letter == letter {
			n, err := strconv.ParseUint(digits, 10, 64)
			return n * u.seconds, decimal(digits) && err == nil && n <= maxSafe/u.seconds
		}
	}
	return 0, false
}

func spell(secs uint64) string {
	for _, u := range durationUnits[:len(durationUnits)-1] {
		if secs%u.seconds == 0 {
			return fmt.Sprintf("%d%c", secs/u.seconds, u.letter)
		}
	}
	return fmt.Sprintf("%ds", secs)
}

func durationHint(text string) string {
	if d, err := time.ParseDuration(text); err == nil && d > 0 && d%time.Second == 0 {
		return "write " + spell(uint64(d/time.Second))
	}
	return "write a whole number and 1 unit (s, m, h or d), such as 90s, 30m, 1h or 2d"
}

func (v value) duration() uint64 {
	if v.null() {
		return 0
	}
	text, ok := v.text()
	if !ok {
		return 0
	}
	secs, err := ParseSeconds(text)
	switch {
	case err != nil:
		v.fail("%v", err)
	case secs == 0:
		v.empty(text)
	default:
		return secs
	}
	return 0
}

// ParseSeconds reads a lifetime as policy.yaml writes it, a whole number and 1 unit (s, m, h or d), and returns whole
// seconds. It judges the spelling only: a lifetime of 0 reads as 0, and the range of a lifetime is the caller's rule.
func ParseSeconds(text string) (uint64, error) {
	secs, ok := seconds(text)
	if !ok {
		return 0, fmt.Errorf("%s is not a duration, %s", quote(text), durationHint(text))
	}
	return secs, nil
}

// rfc3339 is the 1 spelling of a time. time.Parse also reads a comma fraction, a fraction its layout lacks and a 1-digit
// hour, so the text is matched before it is parsed.
var rfc3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$`)

func (v value) timestamp() int64 {
	if v.null() {
		return 0
	}
	text, ok := v.text()
	if !ok {
		return 0
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || !rfc3339.MatchString(text) {
		v.fail("%s is not a time, write an RFC 3339 timestamp with a zone and no fraction, such as 2027-03-01T00:00:00Z", quote(text))
		return 0
	}
	return t.Unix()
}

func (v value) list() []value {
	switch {
	case v.null():
		return nil
	case v.n.Kind != yaml.SequenceNode:
		v.fail("%s must be a list, written [a, b] or with one - item on each line", v.field)
		return nil
	case len(v.n.Content) == 0:
		v.empty("[]")
		return nil
	}
	items := make([]value, len(v.n.Content))
	for i, n := range v.n.Content {
		items[i] = v.child(n, n.Line, canon.PathIndex(v.path, i), fmt.Sprintf("%s[%d]", v.field, i), "")
	}
	return items
}

func listOf[T any](v value, read func(value) T) policydoc.List[T] {
	var out []T
	for _, item := range v.list() {
		out = append(out, read(item))
	}
	return policydoc.NewList(out...)
}

func (v value) strs() policydoc.List[string] { return listOf(v, value.str) }

type pair struct {
	name string
	key  *yaml.Node
	node *yaml.Node
}

// pairs returns the entries of a mapping, refusing and dropping a repeated key. An empty mapping is refused unless allowEmpty.
func (v value) pairs(allowEmpty bool) []pair {
	switch {
	case v.null():
		return nil
	case v.n.Kind != yaml.MappingNode:
		v.fail("%s must be a mapping, written as key: value lines", v.field)
		return nil
	case len(v.n.Content) == 0:
		if !allowEmpty {
			v.empty("{}")
		}
		return nil
	}
	firstLine := map[string]int{}
	var out []pair
	for i := 0; i < len(v.n.Content); i += 2 {
		key := value{r: v.r, n: v.n.Content[i], field: "a key of " + v.field}
		name := key.str()
		switch first, twice := firstLine[name]; {
		case name == "":
		case twice:
			key.fail("key %s appears twice, first at line %d", quote(name), first)
		default:
			firstLine[name] = key.n.Line
			out = append(out, pair{name: name, key: key.n, node: v.n.Content[i+1]})
		}
	}
	return out
}

type schema struct {
	kind     string
	required []string
	fields   map[string]func(value)
}

func (v value) object(s schema, allowEmpty bool) {
	seen := map[string]bool{}
	for _, p := range v.pairs(allowEmpty) {
		read, known := s.fields[p.name]
		if !known {
			v.r.fail(p.key, "unknown field %s in %s%s", quote(p.name), v.field, hint(s.kind, p.name))
			continue
		}
		seen[p.name] = true
		absent := ""
		if !slices.Contains(s.required, p.name) {
			absent = cmp.Or(absences[s.kind+"."+p.name], "none")
		}
		read(v.child(p.node, p.key.Line, canon.PathField(v.path, cmp.Or(documentNames[s.kind+"."+p.name], p.name)), p.name, absent))
	}
	if v.n.Kind != yaml.MappingNode {
		return
	}
	for _, name := range s.required {
		if !seen[name] {
			v.fail("%s needs the field %s", v.field, quote(name))
		}
	}
}

func entriesOf[T any](v value, allowEmpty bool, label string, read func(value) T) policydoc.Entries[T] {
	var out []policydoc.Entry[T]
	for _, p := range v.pairs(allowEmpty) {
		field := label + " " + quote(p.name)
		out = append(out, policydoc.Entry[T]{Name: p.name, Value: read(v.child(p.node, p.key.Line, canon.PathKey(v.path, p.name), field, ""))})
	}
	// pairs has dropped a repeated name and refused one that is not UTF-8, so NewEntries has nothing left to refuse. The error
	// is still reported, so that a change to either does not drop a refusal without a trace.
	entries, err := policydoc.NewEntries(out...)
	if err != nil {
		v.fail("%s: %v", v.field, err)
	}
	return entries
}
