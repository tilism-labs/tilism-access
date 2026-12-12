// Package jsondoc holds the 2 rules that every `--json` document of tlmaccess shares: how it is written and how a time is
// spelt in it. Each command owns its document's shape, so the documents can't drift apart on these rules.
package jsondoc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Write writes doc as JSON and a newline to w in 1 write, which a reader takes as 1 document. It writes `<`, `>` and
// `&` unescaped, because a document's bounds are measured before encoding and the 6-byte HTML escapes would let it grow
// to 6 times the bound that a reader sizes its cap by.
func Write(w io.Writer, doc any) error {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("the document could not be encoded: %w", err)
	}
	if _, err := w.Write(raw.Bytes()); err != nil {
		return fmt.Errorf("the document could not be written: %w", err)
	}
	return nil
}

// Time is t in UTC to the second, the form of every time that the owner reads, on a screen and in a `--json` document.
func Time(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
