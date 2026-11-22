package hostanswer

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
)

const (
	rolledBackLine = `{"rolled_back":true,"v":1}` + "\n"
	pendingLine    = `{"pending":true,"rolled_back":false,"v":1}` + "\n"
	livenessLine   = `{"running":true,"started":1900000000,"v":1,"version":"v-test"}` + "\n"
)

func TestDecodeReadsTheHostsLinesAndCanonWritesThemBack(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer any
		line   string
		decode func([]byte) (any, error)
	}{
		{"rolled back", &RolledBack{RolledBack: true, V: 1}, rolledBackLine, decodeRolledBack},
		{"pending", &RolledBack{Pending: true, V: 1}, pendingLine, decodeRolledBack},
		{"a run that is going", &Liveness{Running: true, Started: 1900000000, V: 1, Version: "v-test"}, livenessLine, decodeLiveness},
		{"a host that has not run", &Liveness{V: 1, Version: "(devel)"}, `{"v":1,"version":"(devel)"}` + "\n", decodeLiveness},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := canon.Encode(c.answer)
			if err != nil || string(b)+"\n" != c.line {
				t.Fatalf("canon.Encode gave %q, %v; want %q", b, err, c.line)
			}
			if got, err := c.decode([]byte(c.line)); err != nil || !reflect.DeepEqual(got, c.answer) {
				t.Errorf("Decode gave %+v, %v; want %+v", got, err, c.answer)
			}
		})
	}
}

func decodeRolledBack(b []byte) (any, error) {
	a, err := DecodeRolledBack(b)
	return &a, err
}

func decodeLiveness(b []byte) (any, error) {
	a, err := DecodeLiveness(b)
	return &a, err
}

func TestDecodeRefusesWhatTheHostNeverWrites(t *testing.T) {
	for _, c := range []struct {
		name string
		raw  string
		is   error
		msg  string
		live bool
	}{
		{"v 2", `{"rolled_back":true,"v":2}` + "\n", nil, "v is not 1", false},
		{"both true", `{"pending":true,"rolled_back":true,"v":1}` + "\n", nil, "not exactly 1 true", false},
		{"neither true", `{"rolled_back":false,"v":1}` + "\n", nil, "not exactly 1 true", false},
		{"no line end", strings.TrimSuffix(rolledBackLine, "\n"), nil, "not 1 line", false},
		{"2 line ends", rolledBackLine + "\n", canon.ErrNotCanonical, "", false},
		{"a space after a colon", `{"rolled_back": true,"v":1}` + "\n", canon.ErrNotCanonical, "", false},
		{"an unknown field", `{"rolled_back":true,"v":1,"w":1}` + "\n", canon.ErrUnknownField, "", false},
		{"4 KiB of line", `{"rolled_back":true,"v":1}` + strings.Repeat(" ", MaxAnswer) + "\n", nil, "not 1 line", false},
		{"nothing", "", nil, "not 1 line", false},
		{"v 2 of a liveness", `{"v":2,"version":"a"}` + "\n", nil, "v is not 1", true},
		{"a started before the epoch", `{"started":-1,"v":1,"version":"a"}` + "\n", nil, "before the epoch", true},
		{"an empty version", `{"v":1,"version":""}` + "\n", nil, "version is not", true},
		{"a version with an escape sequence", `{"v":1,"version":"\u001b[2J"}` + "\n", nil, "version is not", true},
		{"a version with a space", `{"v":1,"version":"a b"}` + "\n", nil, "version is not", true},
		{"a version of 65 bytes", `{"v":1,"version":"` + strings.Repeat("a", 65) + `"}` + "\n", canon.ErrLimit, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			if c.live {
				var a Liveness
				a, err = DecodeLiveness([]byte(c.raw))
				if a != (Liveness{}) {
					t.Errorf("DecodeLiveness kept %+v of a refused answer", a)
				}
			} else {
				var a RolledBack
				a, err = DecodeRolledBack([]byte(c.raw))
				if a != (RolledBack{}) {
					t.Errorf("DecodeRolledBack kept %+v of a refused answer", a)
				}
			}
			if !errors.Is(err, ErrNotAnswer) || (c.is != nil && !errors.Is(err, c.is)) || (err != nil && !strings.Contains(err.Error(), c.msg)) {
				t.Errorf("got %v, want ErrNotAnswer wrapping %v and saying %q", err, c.is, c.msg)
			}
		})
	}
}
