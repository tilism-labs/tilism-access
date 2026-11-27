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
		{"a delegate config of 2 rules", &DelegateConfig{Rules: 2, V: 1}, `{"rules":2,"v":1}` + "\n", decodeDelegateConfig},
		{"a policy anchor", &PolicyAnchored{Hash: policyHash, V: 1, Version: 3}, `{"hash":"` + policyHash + `","v":1,"version":3}` + "\n", decodePolicyAnchored},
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

func decodeDelegateConfig(b []byte) (any, error) {
	a, err := DecodeDelegateConfig(b)
	return &a, err
}

func decodePolicyAnchored(b []byte) (any, error) {
	a, err := DecodePolicyAnchored(b)
	return &a, err
}

var policyHash = "sha256:" + strings.Repeat("a", 64)

func TestDecodeRefusesWhatTheHostNeverWrites(t *testing.T) {
	for _, c := range []struct {
		name   string
		raw    string
		is     error
		msg    string
		decode func([]byte) (any, error)
	}{
		{"v 2", `{"rolled_back":true,"v":2}` + "\n", nil, "v is not 1", decodeRolledBack},
		{"both true", `{"pending":true,"rolled_back":true,"v":1}` + "\n", nil, "not exactly 1 true", decodeRolledBack},
		{"neither true", `{"rolled_back":false,"v":1}` + "\n", nil, "not exactly 1 true", decodeRolledBack},
		{"no line end", strings.TrimSuffix(rolledBackLine, "\n"), nil, "not 1 line", decodeRolledBack},
		{"2 line ends", rolledBackLine + "\n", canon.ErrNotCanonical, "", decodeRolledBack},
		{"a space after a colon", `{"rolled_back": true,"v":1}` + "\n", canon.ErrNotCanonical, "", decodeRolledBack},
		{"an unknown field", `{"rolled_back":true,"v":1,"w":1}` + "\n", canon.ErrUnknownField, "", decodeRolledBack},
		{"4 KiB of line", `{"rolled_back":true,"v":1}` + strings.Repeat(" ", MaxAnswer) + "\n", nil, "not 1 line", decodeRolledBack},
		{"nothing", "", nil, "not 1 line", decodeRolledBack},
		{"v 2 of a liveness", `{"v":2,"version":"a"}` + "\n", nil, "v is not 1", decodeLiveness},
		{"a started before the epoch", `{"started":-1,"v":1,"version":"a"}` + "\n", nil, "before the epoch", decodeLiveness},
		{"an empty version", `{"v":1,"version":""}` + "\n", nil, "version is not", decodeLiveness},
		{"a version with an escape sequence", `{"v":1,"version":"\u001b[2J"}` + "\n", nil, "version is not", decodeLiveness},
		{"a version with a space", `{"v":1,"version":"a b"}` + "\n", nil, "version is not", decodeLiveness},
		{"a version of 65 bytes", `{"v":1,"version":"` + strings.Repeat("a", 65) + `"}` + "\n", canon.ErrLimit, "", decodeLiveness},
		{"v 2 of a delegate config", `{"rules":1,"v":2}` + "\n", nil, "v is not 1", decodeDelegateConfig},
		{"a delegate config of no rules", `{"rules":0,"v":1}` + "\n", nil, "no rules", decodeDelegateConfig},
		{"v 2 of a policy anchor", `{"hash":"` + policyHash + `","v":2,"version":3}` + "\n", nil, "v is not 1", decodePolicyAnchored},
		{"a policy anchor of version 0", `{"hash":"` + policyHash + `","v":1,"version":0}` + "\n", nil, "no version", decodePolicyAnchored},
		{"a policy anchor with no hash", `{"hash":"","v":1,"version":3}` + "\n", nil, "hash is not", decodePolicyAnchored},
		{"a policy anchor with a hash in upper case", `{"hash":"sha256:` + strings.Repeat("A", 64) + `","v":1,"version":3}` + "\n", nil, "hash is not", decodePolicyAnchored},
		{"a policy anchor with a hash of 72 bytes", `{"hash":"` + policyHash + `a","v":1,"version":3}` + "\n", canon.ErrLimit, "", decodePolicyAnchored},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := c.decode([]byte(c.raw))
			if !reflect.ValueOf(a).Elem().IsZero() {
				t.Errorf("the decoder kept %+v of a refused answer", a)
			}
			if !errors.Is(err, ErrNotAnswer) || (c.is != nil && !errors.Is(err, c.is)) || (err != nil && !strings.Contains(err.Error(), c.msg)) {
				t.Errorf("got %v, want ErrNotAnswer wrapping %v and saying %q", err, c.is, c.msg)
			}
		})
	}
}
