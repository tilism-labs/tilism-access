package testvectors

import (
	"errors"
	"testing"
	"testing/fstest"
)

func TestEscapesRefusesACaseOfNeitherForm(t *testing.T) {
	for _, row := range []struct {
		name string
		json string
	}{
		{"an input and an id", `{"id":"reuse-live","input":"7331","want":"s1"}`},
		{"no input and no id", `{"want":"s1"}`},
		{"values with no id", `{"values":{"until":"7331"},"want":"s1"}`},
		{"an input that is not hex", `{"input":"zz","want":"s1"}`},
	} {
		t.Run(row.name, func(t *testing.T) {
			fsys := fstest.MapFS{"strings/escapes.json": {Data: []byte(`{"escapes":[` + row.json + `]}`)}}
			if _, err := readEscapes(fsys); !errors.Is(err, ErrEscapeCase) {
				t.Errorf("readEscapes error = %v; want %v", err, ErrEscapeCase)
			}
		})
	}
}
