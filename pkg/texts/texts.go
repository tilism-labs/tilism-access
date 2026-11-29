package texts

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

//go:embed strings.json
var files embed.FS

const (
	PlaceholderUntil = "{until}"
	PlaceholderHost  = "{host}"
)

// slots maps each placeholder name that a text may hold to whether its value is a list.
var slots = map[string]bool{
	"until":          false,
	"host":           false,
	"version":        false,
	"stored_version": false,
	"count":          false,
	"tenant":         false,
	"principal":      false,
	"agent":          false,
	"key":            false,
	"role":           false,
	"account":        false,
	"delegation":     false,
	"expires":        false,
	"targets":        true,
}

var (
	ErrDuplicateID = errors.New("texts: a template id is used twice")
	ErrPlaceholder = errors.New("texts: a template has a brace that is not a known placeholder")
	// ErrText is a template whose id or text is empty or holds a byte that is not printable ASCII, which the decoder's
	// Description refuses.
	ErrText   = errors.New("texts: a template id or text is empty or is not printable ASCII")
	ErrNoText = errors.New("texts: there is no template of that id")
	// ErrSlots is a [Fill] whose values are not exactly the slots of the text: a slot with no value, a value for a slot
	// the text lacks, or a list where 1 value is taken or the reverse.
	ErrSlots = errors.New("texts: the values do not match the slots of the text")
	// ErrValue is a value, or an item of a list, that is empty or not valid UTF-8, or a list with no item.
	ErrValue = errors.New("texts: a value is empty or is not valid UTF-8")
)

var limits = canon.Limits{MaxBytes: 64 << 10, MaxDepth: 4, MaxKey: 16, MaxString: 512, MaxEntries: 64, MaxValues: 512, MaxHeld: 1 << 20}

type template struct {
	ID   string `bundle:"id"`
	Text string `bundle:"text"`
}

type templatesFile struct {
	Strings canon.List[template] `bundle:"strings"`
}

// Templates returns the embedded texts that a client shows a person, by id. It fails when strings.json is not
// canonical, when an id is used twice ([ErrDuplicateID]), when an id or a text is empty or not printable ASCII
// ([ErrText]), and when a brace is not a known placeholder ([ErrPlaceholder]).
func Templates() (map[string]string, error) { return readTemplates(files) }

func readTemplates(fsys fs.FS) (map[string]string, error) {
	raw, err := fs.ReadFile(fsys, "strings.json")
	if err != nil {
		return nil, fmt.Errorf("texts: %w", err)
	}
	var m templatesFile
	if _, err := canon.Decode(raw, limits, &m); err != nil {
		return nil, fmt.Errorf("texts: strings.json: %w", err)
	}
	texts := make(map[string]string, m.Strings.Len())
	for _, s := range m.Strings.All() {
		if !printableASCII(s.ID) || !printableASCII(s.Text) {
			return nil, fmt.Errorf("%w: %q", ErrText, s.ID)
		}
		if _, seen := texts[s.ID]; seen {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateID, s.ID)
		}
		if _, err := parse(s.Text); err != nil {
			return nil, fmt.Errorf("text %q: %w", s.ID, err)
		}
		texts[s.ID] = s.Text
	}
	return texts, nil
}

func printableASCII(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7E }) < 0
}

type piece struct {
	text string
	slot bool
}

// parse splits text into literal runs and slots. Every { starts a known name that } closes, and any other { or } is
// [ErrPlaceholder].
func parse(text string) ([]piece, error) {
	var out []piece
	for text != "" {
		open := strings.IndexAny(text, "{}")
		if open < 0 {
			return append(out, piece{text: text}), nil
		}
		if text[open] == '}' {
			return nil, fmt.Errorf("%w: a } that closes nothing", ErrPlaceholder)
		}
		if open > 0 {
			out = append(out, piece{text: text[:open]})
		}
		rest := text[open+1:]
		end := strings.IndexAny(rest, "{}")
		if end < 0 || rest[end] != '}' {
			return nil, fmt.Errorf("%w: a { that no } closes", ErrPlaceholder)
		}
		name := rest[:end]
		if _, known := slots[name]; !known {
			return nil, fmt.Errorf("%w: {%s}", ErrPlaceholder, name)
		}
		out = append(out, piece{text: name, slot: true})
		text = rest[end+1:]
	}
	return out, nil
}

// Fill returns the text of id with each slot replaced by its value from values, escaped by [Escape]. It fails on a text
// with a {targets} slot.
func Fill(id string, values map[string]string) (string, error) { return FillList(id, values, nil) }

// FillList returns the text of id with each slot replaced by its escaped value from values or its escaped items from
// lists, scanning once so a value that holds a brace stays literal. It fails with [ErrNoText] for an unknown id,
// [ErrSlots] when values and lists are not exactly the text's slots, and [ErrValue] for an empty or non-UTF-8 value or
// an empty list.
func FillList(id string, values map[string]string, lists map[string][]string) (string, error) {
	texts, err := Templates()
	if err != nil {
		return "", err
	}
	text, ok := texts[id]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrNoText, id)
	}
	pieces, err := parse(text)
	if err != nil {
		return "", err
	}
	if err := matchSlots(pieces, values, lists); err != nil {
		return "", fmt.Errorf("text %q: %w", id, err)
	}
	var b strings.Builder
	for _, p := range pieces {
		if !p.slot {
			b.WriteString(p.text)
			continue
		}
		filled, err := fillSlot(p.text, values, lists)
		if err != nil {
			return "", fmt.Errorf("text %q, slot {%s}: %w", id, p.text, err)
		}
		b.WriteString(filled)
	}
	return b.String(), nil
}

func matchSlots(pieces []piece, values map[string]string, lists map[string][]string) error {
	used := map[string]bool{}
	for _, p := range pieces {
		if !p.slot {
			continue
		}
		used[p.text] = true
		_, one := values[p.text]
		_, many := lists[p.text]
		switch {
		case one && many:
			return fmt.Errorf("%w: {%s} is given a value and a list", ErrSlots, p.text)
		case slots[p.text] && !many, !slots[p.text] && !one:
			return fmt.Errorf("%w: {%s} has no value of the form it takes", ErrSlots, p.text)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		if !used[name] {
			return fmt.Errorf("%w: a value for {%s}, which the text lacks", ErrSlots, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(lists)) {
		if !used[name] {
			return fmt.Errorf("%w: a list for {%s}, which the text lacks", ErrSlots, name)
		}
	}
	return nil
}

func fillSlot(name string, values map[string]string, lists map[string][]string) (string, error) {
	if !slots[name] {
		return escapeValue(values[name])
	}
	items := lists[name]
	if len(items) == 0 {
		return "", fmt.Errorf("%w: the list has no item", ErrValue)
	}
	escaped := make([]string, len(items))
	for i, item := range items {
		var err error
		if escaped[i], err = escapeValue(item); err != nil {
			return "", err
		}
	}
	return joinList(escaped), nil
}

// joinList writes 1 item as it is, 2 as "A and B", and more as "A, B and C", as the decoder's sentence_list does.
func joinList(items []string) string {
	last := len(items) - 1
	if last == 0 {
		return items[0]
	}
	return strings.Join(items[:last], ", ") + " and " + items[last]
}

// escapeValue is [Escape] of a slot's value, and fails closed on an empty one.
func escapeValue(value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%w: the value is empty", ErrValue)
	}
	return Escape(value)
}

// Escape writes text as printable ASCII: a backslash becomes 2, a byte from 0x20 to 0x7E stays, and any other character
// becomes \u{ with at least 4 upper-case hex digits and }, so no value can pass for an escape it did not write. It
// fails with [ErrValue] when text is not valid UTF-8.
func Escape(text string) (string, error) {
	if !utf8.ValidString(text) {
		return "", fmt.Errorf("%w: the value is not valid UTF-8", ErrValue)
	}
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r >= 0x20 && r <= 0x7E:
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
		}
	}
	return b.String(), nil
}
