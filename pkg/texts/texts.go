package texts

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"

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
	ErrText = errors.New("texts: a template id or text is empty or is not printable ASCII")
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
