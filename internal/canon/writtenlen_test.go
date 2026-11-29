package canon

import (
	"errors"
	"testing"
)

func TestWrittenLenCountsEachEscapeAsTheEncoderWritesIt(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want int
	}{
		{name: "plain text and a multi-byte rune, as they are", s: "abé", want: 4},
		{name: "a quote and a backslash, 2 bytes each", s: `"\`, want: 4},
		{name: "the 5 short forms, 2 bytes each", s: "\b\t\n\f\r", want: 10},
		{name: "another control character, 6 bytes", s: "\x01", want: 6},
		{name: "the empty string", s: "", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := WrittenLen(tt.s)
			if err != nil || got != tt.want {
				t.Errorf("WrittenLen(%q) = %d, %v, want %d", tt.s, got, err, tt.want)
			}
		})
	}
	if _, err := WrittenLen("\xff"); !errors.Is(err, ErrNotCanonical) {
		t.Errorf("WrittenLen of invalid UTF-8: %v, want ErrNotCanonical", err)
	}
}
