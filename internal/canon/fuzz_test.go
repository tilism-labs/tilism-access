package canon

import (
	"bytes"
	"errors"
	"testing"
)

var sentinels = []error{ErrNotCanonical, ErrDuplicateKey, ErrUnknownField, ErrMissingField, ErrFieldType, ErrLimit}

func isRefusal(err error) bool {
	for _, s := range sentinels {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// FuzzDecode requires a refusal to wrap a sentinel of the package and an accepted input to be the canonical encoding of
// what it decoded to. It runs decodeStrict, without the re-encoding backup, so a spelling that the decoder's grammar
// lets through fails here.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(base))
	f.Add([]byte(`{"admin_keys":[{"key":"k","serial":"1201"}],"expires":-5,"extra":{"max":0,"open":true},"limits":{"max":1,"open":true},"names":{"a":{"a":"x","tags":["p"]},"b":{}},"nums":[1,-2],"previous":"p","server":"s","tenant":"t","version":2}`))
	f.Add([]byte(swap(`"t"`, `"\u001f\n\"\\"`)))
	f.Add([]byte(swap(`"server"`, "\"names\":{\"\U0001F600\":{},\"～\":{}},\"server\"")))
	caps := tstCaps(func(l *Limits) {
		l.MaxBytes, l.MaxDepth, l.MaxKey, l.MaxString, l.MaxEntries, l.MaxValues, l.MaxHeld = 1<<12, 6, 16, 64, 8, 200, 1<<14
	})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var doc tstDoc
		if err := decodeStrict(raw, caps, &doc); err != nil {
			if !isRefusal(err) {
				t.Fatalf("a refusal that wraps no sentinel: %v", err)
			}
			return
		}
		out, err := Encode(&doc)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("accepted %q, which encodes back to %q, %v", raw, out, err)
		}
	})
}
