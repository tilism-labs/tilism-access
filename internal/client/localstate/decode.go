package localstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// DecodeJSON reads the 1 JSON value that raw holds into v, and refuses a field that v lacks and anything after the value, so
// that a misspelt or newer file is never half read. The caller bounds raw before the call.
func DecodeJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	// Token, not More: More is false before a closing bracket, so it lets `}` or `]` through.
	if _, tokErr := dec.Token(); err == nil && !errors.Is(tokErr, io.EOF) {
		err = errors.New("data follows the JSON value")
	}
	return err
}
