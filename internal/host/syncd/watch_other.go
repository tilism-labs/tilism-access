//go:build unix && !linux

package syncd

import (
	"log/slog"
	"time"
)

func newWatch(dir string, interval time.Duration, log *slog.Logger) *watch {
	log.Info("the outbox is polled until this system has a kqueue watch", "interval", interval)
	return newPoll(dir, interval)
}
