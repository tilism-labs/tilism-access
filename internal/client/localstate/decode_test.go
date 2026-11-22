package localstate

import (
	"strings"
	"testing"
)

func TestDecodeJSONReadsOneValueOfKnownFieldsAndNothingAfterIt(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"a value and a newline", "{\"n\":1}\n", ""},
		{"a second value", `{"n":1} {"n":2}`, "data follows"},
		{"a closing brace", `{"n":1}}`, "data follows"},
		{"a closing bracket", `{"n":1}]`, "data follows"},
		{"a field it does not know", `{"n":1,"x":2}`, "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v struct {
				N int `json:"n"`
			}
			err := DecodeJSON([]byte(tt.raw), &v)
			if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("DecodeJSON(%q) = %v, want an error containing %q", tt.raw, err, tt.want)
			}
		})
	}
}
