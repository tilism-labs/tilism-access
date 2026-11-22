package texts

import (
	"testing"

	"github.com/tilism-labs/tilism-access/testvectors"
)

func TestEscapeAndFillPassTheSharedVectors(t *testing.T) {
	cases, err := testvectors.Escapes()
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("testvectors has no escapes case")
	}
	for i, c := range cases {
		var got string
		if c.ID == "" {
			got, err = Escape(c.Input)
		} else {
			got, err = FillList(c.ID, c.Values, c.Lists)
		}
		if err != nil || got != c.Want {
			t.Errorf("escapes case %d = %q, %v; want %q", i, got, err, c.Want)
		}
	}
}
