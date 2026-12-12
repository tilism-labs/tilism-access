package cacmd

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tilism-labs/tilism-access/internal/ca"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
)

const metricsEvery = 15 * time.Second

// metricsMode is the mode of the metrics file, which the textfile collector of node_exporter reads as another user.
const metricsMode = 0o644

const (
	metricJudged           = "tlmaccess_ca_judge_outcomes_total"
	metricCalls            = "tlmaccess_ca_relay_calls_total"
	metricRecordScans      = "tlmaccess_ca_record_passes_total"
	metricRecordScanFailed = "tlmaccess_ca_record_pass_failures_total"
	metricIgnored          = "tlmaccess_ca_records_ignored_total"
	metricLeaseHeld        = "tlmaccess_ca_lease_held_seconds_total"
)

type callKey struct{ proc, code string }

// counts is what the CA counts. Label values are the closed names of the CA's own enums and the Connect codes it names,
// never text of the coordinator or of an ask.
type counts struct {
	judged       map[string]uint64
	calls        map[callKey]uint64
	passes       uint64
	passFailures uint64
	ignored      map[string]uint64
	leaseHeld    time.Duration
	hosted       *hostedCounts
}

// metrics is the CA's counters, collected as a [ca.Observer], and is safe for concurrent use. The relay's loop reports
// to it, so nothing that takes long runs under its lock: [metrics.snapshot] copies the counters, and the copy is
// rendered after the lock is released.
type metrics struct {
	mu sync.Mutex
	counts
}

var _ ca.Observer = (*metrics)(nil)

func newMetrics() *metrics {
	return &metrics{counts: counts{judged: map[string]uint64{}, calls: map[callKey]uint64{}, ignored: map[string]uint64{}}}
}

func (m *metrics) Judged(o ca.Outcome) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.judged[o.String()]++
}

func (m *metrics) Called(proc, code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[callKey{proc, code}]++
}

func (m *metrics) RecordPass(p ca.Pass, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passes++
	if err != nil {
		m.passFailures++
		return
	}
	for why, n := range p.IgnoredBy {
		m.ignored[why.String()] += uint64(n) //nolint:gosec // G115: a count is never negative
	}
}

func (m *metrics) LeaseHeld(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leaseHeld += d
}

func (m *metrics) snapshot() counts {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.counts
	c.judged, c.calls, c.ignored = maps.Clone(m.judged), maps.Clone(m.calls), maps.Clone(m.ignored)
	if m.hosted != nil {
		c.hosted = m.hosted.clone()
	}
	return c
}

func (c counts) render() []byte {
	var out bytes.Buffer
	family(&out, metricJudged, "Ask jobs that the judge gave a verdict, by outcome.", rows(c.judged, func(o string) string { return label("outcome", o) }))
	calls := slices.SortedFunc(maps.Keys(c.calls), func(a, b callKey) int {
		return cmp.Or(cmp.Compare(a.proc, b.proc), cmp.Compare(a.code, b.code))
	})
	callRows := make([]row, 0, len(calls))
	for _, k := range calls {
		callRows = append(callRows, row{label("proc", k.proc) + "," + label("code", k.code), strconv.FormatUint(c.calls[k], 10)})
	}
	family(&out, metricCalls, "Lease, Poll and PostResult calls, by procedure and Connect code (ok for success, other for a code that proto.md does not name).", callRows)
	family(&out, metricRecordScans, "Passes of GetRecords over the revocation records, whether or not they completed.", single(c.passes))
	family(&out, metricRecordScanFailed, "Passes of GetRecords that failed, which leave the last set of records in place.", single(c.passFailures))
	family(&out, metricIgnored, "Revocation records that a completed pass ignored, by reason.", rows(c.ignored, func(r string) string { return label("reason", r) }))
	family(&out, metricLeaseHeld, "Seconds that the CA held the tenant's lease, counted when each hold ends, at the next Lease or at the loss.",
		[]row{{"", strconv.FormatFloat(c.leaseHeld.Seconds(), 'g', -1, 64)}})
	if c.hosted != nil {
		c.hosted.render(&out)
	}
	return out.Bytes()
}

type row struct{ labels, value string }

func single(n uint64) []row { return []row{{"", strconv.FormatUint(n, 10)}} }

func rows(byKey map[string]uint64, name func(key string) string) []row {
	out := make([]row, 0, len(byKey))
	for _, k := range slices.Sorted(maps.Keys(byKey)) {
		out = append(out, row{name(k), strconv.FormatUint(byKey[k], 10)})
	}
	return out
}

// labelEscaper escapes only a backslash, a double quote and a line feed, as the text format asks. Go's quoting would also
// escape a tab and a control byte in a way that the format's parser refuses.
var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func label(name, value string) string { return name + `="` + labelEscaper.Replace(value) + `"` }

func family(w *bytes.Buffer, name, help string, samples []row) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
	for _, s := range samples {
		if s.labels == "" {
			_, _ = fmt.Fprintf(w, "%s %s\n", name, s.value)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s{%s} %s\n", name, s.labels, s.value)
	}
}

// fileSink writes the metrics to the file at path, replacing it whole on each write, and a write that fails is logged and
// never fatal. The file is 0644, widened after [localstate.WriteFile] makes it 0600, so it is never wider than 0644.
type fileSink struct {
	m       *metrics
	path    string
	every   time.Duration
	log     *slog.Logger
	failing bool
}

func (s *fileSink) write() {
	err := localstate.WriteFile(s.path, s.m.snapshot().render())
	if err == nil {
		err = os.Chmod(s.path, metricsMode) //nolint:gosec // G302: node_exporter reads it as another user
	}
	switch {
	case err != nil && !s.failing:
		s.log.Warn("the metrics file can't be written, and the CA goes on without it", slog.String("path", s.path), slog.String("error", err.Error()))
	case err == nil && s.failing:
		s.log.Info("the metrics file is written again", slog.String("path", s.path))
	}
	s.failing = err != nil
}

// run writes the file every s.every until ctx ends. It leaves the write at the stop to the caller, which knows when the
// last report has been made.
func (s *fileSink) run(ctx context.Context) {
	t := time.NewTicker(s.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.write()
		}
	}
}
