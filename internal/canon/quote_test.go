package canon

import (
	"strings"
	"testing"
)

func TestQuoteUpToClipsAtTheCapAndSaysHowLongTheTextWas(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		limit int
		want  string
	}{
		{name: "text at the cap", text: "abcd", limit: 4, want: `"abcd"`},
		{name: "text over the cap", text: "abcde", limit: 4, want: `"abcd"... (5 bytes)`},
		{name: "text over the cap of Quote", text: strings.Repeat("a", maxQuoted+1), limit: maxQuoted, want: `"` + strings.Repeat("a", maxQuoted) + `"... (33 bytes)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := QuoteUpTo([]byte(tt.text), tt.limit); got != tt.want {
				t.Errorf("QuoteUpTo(%q, %d) = %s, want %s", tt.text, tt.limit, got, tt.want)
			}
			if tt.limit == maxQuoted && Quote([]byte(tt.text)) != tt.want {
				t.Errorf("Quote(%q) = %s, want %s", tt.text, Quote([]byte(tt.text)), tt.want)
			}
		})
	}
}
