package retry

import (
	"testing"
	"time"
)

func TestBackoffDoublesFromOneSecondToAMinuteAndJitterOnlyShortensIt(t *testing.T) {
	for _, row := range []struct {
		n      int
		jitter float64
		want   time.Duration
	}{
		{1, 0, time.Second},
		{2, 0, 2 * time.Second},
		{6, 0, 32 * time.Second},
		{7, 0, time.Minute},
		{1 << 20, 0, time.Minute},
		{0, 0, time.Second},
		{1, 0.5, 875 * time.Millisecond},
		{7, 0.5, 52*time.Second + 500*time.Millisecond},
	} {
		if got := Backoff(row.n, row.jitter); got != row.want {
			t.Errorf("Backoff(%d, %v) = %v; want %v", row.n, row.jitter, got, row.want)
		}
	}
}
