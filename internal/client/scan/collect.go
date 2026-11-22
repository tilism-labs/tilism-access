package scan

import (
	"context"
	"time"
)

// Collect reads 1 host over ssh and parses what it sent. A host that cannot be read comes back with Skipped set to why,
// and no other fact.
func Collect(ctx context.Context, r Reader, name, target string, now time.Time) Host {
	h := Host{Name: name, Target: target, CollectedAt: now.UTC().Format(time.RFC3339)}
	raw, err := r.Read(ctx, target)
	if err != nil {
		h.Skipped = err.Error()
		return h
	}
	parsed, err := Parse(raw)
	if err != nil {
		h.Skipped = err.Error()
		return h
	}
	parsed.Name, parsed.Target, parsed.CollectedAt = h.Name, h.Target, h.CollectedAt
	return parsed
}
