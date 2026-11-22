package testvectors

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

// ErrEscapeCase is an escapes case that is neither a case of the escape alone nor a case of a fill, or whose hex does
// not decode.
var ErrEscapeCase = errors.New("testvectors: an escapes case breaks a rule of its file")

type escapeEntry struct {
	ID     string                            `bundle:"id,omitempty"`
	Input  string                            `bundle:"input,omitempty"`
	Lists  canon.Entries[canon.List[string]] `bundle:"lists,omitempty"`
	Values canon.Entries[string]             `bundle:"values,omitempty"`
	Want   string                            `bundle:"want"`
}

type escapesFile struct {
	Escapes canon.List[escapeEntry] `bundle:"escapes"`
}

// EscapeCase is 1 case of the escapes vectors with its hex decoded. It is a case of the escape alone when ID is empty,
// and of a fill otherwise.
type EscapeCase struct {
	ID     string
	Input  string
	Values map[string]string
	Lists  map[string][]string
	Want   string
}

// Escapes returns the cases of strings/escapes.json in file order. It fails with [ErrEscapeCase] when a case has both
// an input and an id or values, or neither, or hex that does not decode, and as [Load] does when the file is not
// canonical or has a field the schema does not.
func Escapes() ([]EscapeCase, error) { return readEscapes(corpus) }

func readEscapes(fsys fs.FS) ([]EscapeCase, error) {
	raw, err := fs.ReadFile(fsys, "strings/escapes.json")
	if err != nil {
		return nil, fmt.Errorf("testvectors: %w", err)
	}
	var f escapesFile
	if _, err := canon.Decode(raw, limits, &f); err != nil {
		return nil, fmt.Errorf("testvectors: escapes: %w", err)
	}
	out := make([]EscapeCase, 0, f.Escapes.Len())
	for i, e := range f.Escapes.All() {
		c, err := e.decode()
		if err != nil {
			return nil, fmt.Errorf("testvectors: escapes case %d: %w", i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

func (e escapeEntry) decode() (EscapeCase, error) {
	if (e.Input != "") == (e.ID != "" || e.Values.Len() > 0 || e.Lists.Len() > 0) {
		return EscapeCase{}, fmt.Errorf("%w: a case has an input, or an id with values", ErrEscapeCase)
	}
	if e.Input != "" {
		input, err := unhex(e.Input)
		return EscapeCase{Input: input, Want: e.Want}, err
	}
	if e.ID == "" {
		return EscapeCase{}, fmt.Errorf("%w: a fill case has no id", ErrEscapeCase)
	}
	values := make(map[string]string, e.Values.Len())
	for v := range e.Values.All() {
		value, err := unhex(v.Value)
		if err != nil {
			return EscapeCase{}, err
		}
		values[v.Name] = value
	}
	lists := make(map[string][]string, e.Lists.Len())
	for l := range e.Lists.All() {
		items := make([]string, 0, l.Value.Len())
		for _, item := range l.Value.All() {
			value, err := unhex(item)
			if err != nil {
				return EscapeCase{}, err
			}
			items = append(items, value)
		}
		lists[l.Name] = items
	}
	return EscapeCase{ID: e.ID, Values: values, Lists: lists, Want: e.Want}, nil
}

func unhex(s string) (string, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrEscapeCase, err)
	}
	return string(b), nil
}
