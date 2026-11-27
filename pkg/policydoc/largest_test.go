package policydoc_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc/policydoctest"
)

func TestTheLargestLegalDocumentParsesInsideItsLimits(t *testing.T) {
	caps := canon.Caps(reflect.TypeFor[policydoc.Doc]())
	doc := policydoctest.Largest(t, policydoctest.AdminKeyLines(t, caps[".admin_keys"]))
	raw, err := canon.Encode(&doc)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	limits := policydoc.Limits
	if len(raw) > limits.MaxBytes {
		t.Fatalf("the largest document is %d bytes, over the byte cap of %d", len(raw), limits.MaxBytes)
	}
	_, charged, err := policydoc.Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	t.Logf("the largest legal document is %d bytes and is charged %d of the %d byte budget", len(raw), charged, limits.MaxHeld)
	if charged > limits.MaxHeld*3/4 {
		t.Errorf("charged %d bytes, over 3/4 of the budget of %d", charged, limits.MaxHeld)
	}
	tight := limits
	tight.MaxValues /= 2
	if _, err := canon.Decode(raw, tight, new(policydoc.Doc)); !errors.Is(err, policydoc.ErrLimit) {
		t.Errorf("decoding under half the cap on values = %v; want ErrLimit, so that the cap is within a factor of 2 of the largest legal document", err)
	}
}
