// Package retry is the wait between 2 tries of a call to the coordinator that failed. A wait doubles from 1 s to 60 s and
// jitter takes up to a quarter off it, so that clients that failed together do not retry together.
package retry

import (
	"context"
	"crypto/rand"
	"math/big"
	"time"
)

const (
	minWait = time.Second
	maxWait = time.Minute
	// jitterShare is how much of a wait the jitter may take off, so that the wait never passes [maxWait].
	jitterShare = 0.25
	jitterSteps = 1 << 20
)

// Backoff is the wait after the nth try in a row that failed, for n of 1 or more: 1 s doubling to 60 s, less a share of it
// that jitter, in [0, 1), picks.
func Backoff(n int, jitter float64) time.Duration {
	d := min(minWait<<(min(max(n, 1), 7)-1), maxWait) // the 7th wait would be 64 s, over the cap, so a larger shift is never needed
	return d - time.Duration(float64(d)*jitterShare*jitter)
}

// RandomFraction is a number in [0, 1) for the jitter of [Backoff]. It comes from crypto/rand, and a read that fails gives
// 0, which is no jitter and a valid wait.
func RandomFraction() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(jitterSteps))
	if err != nil {
		return 0
	}
	return float64(n.Int64()) / jitterSteps
}

func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
