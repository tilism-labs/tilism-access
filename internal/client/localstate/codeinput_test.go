package localstate

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

func TestReadCodeInputReadsOneLineAndLeavesTheRest(t *testing.T) {
	t.Parallel()
	full := strings.Repeat("A", maxCodeLine)
	for _, tc := range []struct {
		name, in, line, rest string
		plain                bool
	}{
		{name: "a line and the next", in: "ABCD-EFGH\nsecond\n", line: "ABCD-EFGH", rest: "second\n"},
		{name: "a CRLF line ending", in: "ABCD-EFGH\r\nsecond\n", line: "ABCD-EFGH", rest: "second\n"},
		{name: "a line with no newline at the end", in: "ABCD-EFGH", line: "ABCD-EFGH"},
		{name: "an empty line", in: "\nsecond\n", line: "", rest: "second\n"},
		{name: "a line of exactly 64 bytes", in: full + "\nsecond\n", line: full, rest: "second\n"},
		{name: "a reader that is no byte reader", in: "ABCD-EFGH\n", line: "ABCD-EFGH", plain: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var r io.Reader = bufio.NewReader(strings.NewReader(tc.in))
			if tc.plain {
				r = iotest.OneByteReader(strings.NewReader(tc.in))
			}
			got, err := ReadCodeInput(r)
			if err != nil || string(got) != tc.line {
				t.Fatalf("ReadCodeInput = %q, %v, want %q", got, err, tc.line)
			}
			if tc.plain {
				return
			}
			if rest, err := io.ReadAll(r); err != nil || string(rest) != tc.rest {
				t.Errorf("the reader holds %q (%v) after the line, want %q", rest, err, tc.rest)
			}
		})
	}
}

func TestReadCodeInputTakesALongLineAsATypo(t *testing.T) {
	t.Parallel()
	r := bufio.NewReader(strings.NewReader(strings.Repeat("A", maxCodeLine+1) + "\nABCD-EFGH\n"))
	got, err := ReadCodeInput(r)
	if err != nil || len(got) != 0 {
		t.Fatalf("ReadCodeInput of 65 bytes = %q, %v, want an empty line", got, err)
	}
	if _, err := agentdoc.ReadCode(got); !errors.Is(err, agentdoc.ErrTypo) {
		t.Errorf("ReadCode of the line = %v, want %v", err, agentdoc.ErrTypo)
	}
	if next, err := ReadCodeInput(r); err != nil || string(next) != "ABCD-EFGH" {
		t.Errorf("the next line is %q, %v, want the line after the long one", next, err)
	}
}

func TestReadCodeInputRefusesEmptyInput(t *testing.T) {
	t.Parallel()
	got, err := ReadCodeInput(strings.NewReader(""))
	if !errors.Is(err, ErrNoCode) || got != nil {
		t.Fatalf("ReadCodeInput of empty input = %q, %v, want %v", got, err, ErrNoCode)
	}
}
