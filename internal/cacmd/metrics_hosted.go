package cacmd

import (
	"bytes"
	"maps"
	"strconv"

	"github.com/tilism-labs/tilism-access/internal/cahosted"
)

// The metrics that only the hosted CA writes. Their labels are closed names and never a tenant, so that a coordinator
// that makes tenants makes no series.
const (
	metricHostedBinds     = "tlmaccess_ca_hosted_bind_jobs_total"
	metricHostedReleased  = "tlmaccess_ca_hosted_released_asks_total"
	metricHostedTries     = "tlmaccess_ca_hosted_pending_tries_total"
	metricHostedEvicted   = "tlmaccess_ca_hosted_pending_evicted_total"
	metricHostedExpired   = "tlmaccess_ca_hosted_pending_expired_total"
	metricHostedCurrent   = "tlmaccess_ca_hosted_current_keys"
	metricHostedPending   = "tlmaccess_ca_hosted_pending_keys"
	bindMade, bindRefused = "made", "refused"
)

// hostedCounts is what the hosted CA counts beside [counts]; it is nil for a customer's CA so that its file is unchanged.
type hostedCounts struct {
	binds    map[string]uint64
	released map[string]uint64
	tries    map[string]uint64
	evicted  uint64
	expired  uint64
	// keys reads the gauges from the store. It takes the store's lock, which a report holds while taking the metrics' lock, so
	// it is called only once the counters are copied and no metrics lock is held.
	keys func() (current, pending int)
}

var _ cahosted.Observer = (*metrics)(nil)

func (m *metrics) enableHosted(keys func() (current, pending int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hosted = &hostedCounts{binds: map[string]uint64{}, released: map[string]uint64{}, tries: map[string]uint64{}, keys: keys}
}

func (m *metrics) hostedDo(f func(h *hostedCounts)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosted != nil {
		f(m.hosted)
	}
}

func (m *metrics) Released(why string) { m.hostedDo(func(h *hostedCounts) { h.released[why]++ }) }

func (m *metrics) Bound(refused bool) {
	outcome := bindMade
	if refused {
		outcome = bindRefused
	}
	m.hostedDo(func(h *hostedCounts) { h.binds[outcome]++ })
}

func (m *metrics) Evicted() { m.hostedDo(func(h *hostedCounts) { h.evicted++ }) }

func (m *metrics) Expired(n int) {
	m.hostedDo(func(h *hostedCounts) { h.expired += uint64(max(n, 0)) })
}

func (m *metrics) Tried(result string) { m.hostedDo(func(h *hostedCounts) { h.tries[result]++ }) }

func (h *hostedCounts) clone() *hostedCounts {
	c := *h
	c.binds, c.released, c.tries = maps.Clone(h.binds), maps.Clone(h.released), maps.Clone(h.tries)
	return &c
}

func (h *hostedCounts) render(out *bytes.Buffer) {
	family(out, metricHostedBinds, "Bind jobs that the hosted CA answered, by outcome (made a pending key, or refused with REFUSAL_INVALID).",
		rows(h.binds, func(o string) string { return label("outcome", o) }))
	family(out, metricHostedReleased, "Ask jobs answered with REFUSAL_RELEASED without a judge, by reason.",
		rows(h.released, func(r string) string { return label("reason", r) }))
	family(out, metricHostedTries, "Tries to make a pending key current, by result.",
		rows(h.tries, func(r string) string { return label("result", r) }))
	family(out, metricHostedEvicted, "Pending keys destroyed to make room for a bind job, at the hosted CA's cap of "+strconv.Itoa(cahosted.MaxPending)+".", single(h.evicted))
	family(out, metricHostedExpired, "Pending keys destroyed because no head made them current within their life.", single(h.expired))
	current, pending := h.keys()
	gauge(out, metricHostedCurrent, "Current keys, over every tenant.", current)
	gauge(out, metricHostedPending, "Pending keys, over every tenant.", pending)
}

func gauge(w *bytes.Buffer, name, help string, v int) {
	w.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " gauge\n" + name + " " + strconv.Itoa(v) + "\n")
}
