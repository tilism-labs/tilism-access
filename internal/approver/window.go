package approver

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var ErrTimeWindow = errors.New("approver: outside the hours of the time window")

// TimeWindow is the owner's optional check that approves only in the UTC hours [from, to), which wrap past midnight when
// from is after to ("22-06").
type TimeWindow struct{ from, to int }

// NewTimeWindow reads "HH-HH" as 2 digits each, from 00 to 23 and from 00 to 24, and refuses anything else, and from equal to
// to, with [ErrConfig]. An equal pair is empty or the whole day, and the owner who wants the whole day omits the check.
func NewTimeWindow(s string) (*TimeWindow, error) {
	from, to, _ := strings.Cut(s, "-") // a text with no dash has no end, which hour refuses
	f, errF := hour(from)
	t, errT := hour(to)
	if errF != nil || errT != nil || f > 23 || f == t {
		return nil, fmt.Errorf("%w: window_hours is not HH-HH with a start from 00 to 23, an end from 00 to 24 and the 2 different", ErrConfig)
	}
	return &TimeWindow{from: f, to: t}, nil
}

// hour is the 2 digits of an hour, and no other text. It is read by hand because [strconv.Atoi] reads a sign, which would
// give an hour 2 spellings.
func hour(s string) (int, error) {
	if len(s) != 2 || !isDigit(s[0]) || !isDigit(s[1]) {
		return 0, ErrConfig
	}
	n := (int(s[0])-'0')*10 + int(s[1]) - '0'
	if n > 24 {
		return 0, ErrConfig
	}
	return n, nil
}

func isDigit(b byte) bool { return '0' <= b && b <= '9' }

func (w *TimeWindow) Check(_ context.Context, q Query) error {
	h := q.Now.UTC().Hour()
	in := h >= w.from && h < w.to
	if w.from > w.to {
		in = h >= w.from || h < w.to
	}
	if !in {
		return ErrTimeWindow
	}
	return nil
}
