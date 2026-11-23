// Package waittest is the injected wait of the tests of a publish, which stands in for the 60 seconds that a client waits out
// the service's limit on new heads ([coordinator.Waiter]). It imports nothing of the client, so the tests of package
// coordinator can use it too.
package waittest

import (
	"context"
	"sync"
	"time"
)

// SleepLog is a [coordinator.Waiter.Sleep] that records what it was asked to wait and returns at once. The zero value is ready.
type SleepLog struct {
	mu    sync.Mutex
	slept []time.Duration
}

func (l *SleepLog) Sleep(ctx context.Context, d time.Duration) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.slept = append(l.slept, d)
	return ctx.Err()
}

func (l *SleepLog) Slept() []time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Duration(nil), l.slept...)
}
