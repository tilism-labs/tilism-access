package pushanswer

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

const okAnswer = `{"applied":"","dangers":0,"grants":{"accepted":1},"records":{},"refused":[],"unread":0,"v":1}`

func TestDecodeAnswerRefusesWhatReceiveNeverWrites(t *testing.T) {
	texts := func(n int) string { return `"refused":[` + strings.TrimSuffix(strings.Repeat(`"a",`, n), ",") + `]` }
	for _, c := range []struct {
		name string
		raw  string
		is   error
		msg  string
	}{
		{"a space after a colon", strings.Replace(okAnswer, `"v":1`, `"v": 1`, 1), canon.ErrNotCanonical, ""},
		{"the line end that a reader cuts off", okAnswer + "\n", canon.ErrNotCanonical, ""},
		{"an unknown key", strings.Replace(okAnswer, `"v":1}`, `"v":1,"w":1}`, 1), canon.ErrUnknownField, ""},
		{"v 2", strings.Replace(okAnswer, `"v":1`, `"v":2`, 1), nil, "v is not 1"},
		{"17 unread lines", strings.Replace(okAnswer, `"unread":0`, `"unread":17`, 1), nil, "unread is 17"},
		{"17 refused texts", strings.Replace(okAnswer, `"refused":[]`, texts(wire.MaxFiles+1), 1), canon.ErrLimit, ""},
		{"a refused text 1 byte over the limit of a refusal notice",
			strings.Replace(okAnswer, `"refused":[]`, `"refused":["`+strings.Repeat("a", hostreport.MaxRefusedText+1)+`"]`, 1), nil, "refused text 1 is not 1 to"},
		{"an empty refused text", strings.Replace(okAnswer, `"refused":[]`, `"refused":[""]`, 1), nil, "refused text 1 is not 1 to"},
		{"a refused text with a control character", strings.Replace(okAnswer, `"refused":[]`, `"refused":["a\u0001"]`, 1), nil, "refused text 1 is not 1 to"},
		{"a tally field of 0", strings.Replace(okAnswer, `"accepted":1`, `"accepted":0`, 1), canon.ErrNotCanonical, ""},
		{"a tally field of 17", strings.Replace(okAnswer, `"accepted":1`, `"accepted":17`, 1), nil, "a tally counts more"},
		{"an applied document that is not a hash", strings.Replace(okAnswer, `"applied":""`, `"applied":"sha256:zz"`, 1), nil, "neither empty nor a hash"},
		{"a line over 65,535 bytes", okAnswer + strings.Repeat(" ", MaxAnswer), canon.ErrLimit, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := Decode([]byte(c.raw))
			if !errors.Is(err, ErrNotAnswer) || (c.is != nil && !errors.Is(err, c.is)) || !strings.Contains(err.Error(), c.msg) || !reflect.DeepEqual(a, Answer{}) {
				t.Errorf("Decode gave %+v and %v, want the zero answer and ErrNotAnswer wrapping %v and saying %q", a, err, c.is, c.msg)
			}
		})
	}
}

func TestDecodeAnswerReadsAnAnswerAtEveryLimit(t *testing.T) {
	const hash = "sha256:dc0e355ed7381de75656c30a5a3151ede2cd3569f84957b3397d81c55b7b2c42"
	const most = wire.MaxFiles
	full := Tally{Accepted: most, Deferred: most, Failed: most, Refused: most, Replay: most, Stale: most}
	largest := Answer{Applied: hash, Dangers: canon.MaxSafeInt, Grants: full, Records: full, Unread: most, V: 1}
	for range most {
		largest.Refused = append(largest.Refused, strings.Repeat(`"`, hostreport.MaxRefusedText))
	}
	largestRaw, err := canon.Encode(&largest)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		raw  []byte
		want Answer
	}{
		{"the example of spec/push.md", []byte(`{"applied":"` + hash + `","dangers":0,"grants":{"accepted":1},"records":{"accepted":1},"refused":[],"unread":0,"v":1}`),
			Answer{Applied: hash, Grants: Tally{Accepted: 1}, Records: Tally{Accepted: 1}, Refused: []string{}, V: 1}},
		{"the largest answer", largestRaw, largest},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := Decode(c.raw)
			if err != nil || !reflect.DeepEqual(got, c.want) || len(c.raw)+1 > MaxAnswer {
				t.Errorf("Decode gave %+v and %v for %d bytes, want %+v within %d bytes with the line end", got, err, len(c.raw), c.want, MaxAnswer)
			}
		})
	}
}
