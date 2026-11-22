// Package jsondoc holds the 2 rules that every `--json` document of tilism shares: how it is written and how a time is
// spelt in it. Each command owns its document's shape, so the documents can't drift apart on these rules.
package jsondoc

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Write writes doc as JSON and a newline to w in 1 write, which a reader takes as 1 document. doc is built whole before
// the call, so that a command that fails writes nothing.
func Write(w io.Writer, doc any) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("the document could not be encoded: %w", err)
	}
	if _, err := w.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("the document could not be written: %w", err)
	}
	return nil
}

// Time is t in UTC to the second, the form of every time that the owner reads, on a screen and in a `--json` document.
func Time(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
