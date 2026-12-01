package jsondoc

import (
	"bytes"
	"testing"
)

func TestWriteWritesTheDocumentsBytesWithOneNewlineAndNoHTMLEscapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  any
		want string
	}{
		{
			name: "a string holding <, > and & is written as itself",
			doc:  map[string]string{"line": "a <b> & c"},
			want: "{\"line\":\"a <b> & c\"}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got bytes.Buffer
			if err := Write(&got, tc.doc); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("Write wrote %q, want %q", got.String(), tc.want)
			}
		})
	}
}
