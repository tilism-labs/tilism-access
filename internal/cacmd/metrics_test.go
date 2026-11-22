package cacmd

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/ca"
)

func fed() *metrics {
	m := newMetrics()
	for _, o := range []ca.Outcome{ca.Issued, ca.Issued, ca.Refused, ca.Reposted} {
		m.Judged(o)
	}
	for _, c := range [][2]string{{ca.ProcLease, "ok"}, {ca.ProcLease, "ok"}, {ca.ProcLease, "failed_precondition"}, {ca.ProcPoll, "ok"}, {ca.ProcPostResult, "unavailable"}, {ca.ProcPoll, "other"}} {
		m.Called(c[0], c[1])
	}
	m.RecordPass(ca.Pass{Admitted: 3, Ignored: 3, IgnoredBy: map[ca.IgnoreReason]int{ca.IgnoredUnsigned: 2, ca.IgnoredNotAdmitted: 1}}, nil)
	m.RecordPass(ca.Pass{}, errors.New("the coordinator is down"))
	m.LeaseHeld(55 * time.Second)
	m.LeaseHeld(25*time.Second + 500*time.Millisecond)
	return m
}

func TestMetricsAreTheCountsInThePrometheusTextFormat(t *testing.T) {
	const want = `# HELP tlmaccess_ca_judge_outcomes_total Ask jobs that the judge gave a verdict, by outcome.
# TYPE tlmaccess_ca_judge_outcomes_total counter
tlmaccess_ca_judge_outcomes_total{outcome="issued"} 2
tlmaccess_ca_judge_outcomes_total{outcome="refused"} 1
tlmaccess_ca_judge_outcomes_total{outcome="reposted"} 1
# HELP tlmaccess_ca_relay_calls_total Lease, Poll and PostResult calls, by procedure and Connect code (ok for success, other for a code that proto.md does not name).
# TYPE tlmaccess_ca_relay_calls_total counter
tlmaccess_ca_relay_calls_total{proc="Lease",code="failed_precondition"} 1
tlmaccess_ca_relay_calls_total{proc="Lease",code="ok"} 2
tlmaccess_ca_relay_calls_total{proc="Poll",code="ok"} 1
tlmaccess_ca_relay_calls_total{proc="Poll",code="other"} 1
tlmaccess_ca_relay_calls_total{proc="PostResult",code="unavailable"} 1
# HELP tlmaccess_ca_record_passes_total Passes of GetRecords over the revocation records, whether or not they completed.
# TYPE tlmaccess_ca_record_passes_total counter
tlmaccess_ca_record_passes_total 2
# HELP tlmaccess_ca_record_pass_failures_total Passes of GetRecords that failed, which leave the last set of records in place.
# TYPE tlmaccess_ca_record_pass_failures_total counter
tlmaccess_ca_record_pass_failures_total 1
# HELP tlmaccess_ca_records_ignored_total Revocation records that a completed pass ignored, by reason.
# TYPE tlmaccess_ca_records_ignored_total counter
tlmaccess_ca_records_ignored_total{reason="not_admitted"} 1
tlmaccess_ca_records_ignored_total{reason="unsigned"} 2
# HELP tlmaccess_ca_lease_held_seconds_total Seconds that the CA held the tenant's lease, counted when each hold ends, at the next Lease or at the loss.
# TYPE tlmaccess_ca_lease_held_seconds_total counter
tlmaccess_ca_lease_held_seconds_total 80.5
`
	if got := string(fed().snapshot().render()); got != want {
		t.Errorf("the metrics text is:\n%s\nwant:\n%s", got, want)
	}
}

func TestLabelValuesAreEscapedAsThePrometheusTextFormatAsks(t *testing.T) {
	for _, row := range []struct{ name, value, want string }{
		{"a plain value", "ok", `x="ok"`},
		{"a backslash", `a\b`, `x="a\\b"`},
		{"a double quote", `a"b`, `x="a\"b"`},
		{"a line feed", "a\nb", `x="a\nb"`},
		{"a tab and a rune that Go's quoting would escape", "a\tbé", "x=\"a\tbé\""},
	} {
		t.Run(row.name, func(t *testing.T) {
			if got := label("x", row.value); got != row.want {
				t.Errorf("label = %s; want %s", got, row.want)
			}
		})
	}
}

func TestASnapshotIsNotChangedByLaterReports(t *testing.T) {
	m := fed()
	snap := m.snapshot()
	before := string(snap.render())
	m.Judged(ca.Issued)
	m.Called(ca.ProcLease, "ok")
	m.RecordPass(ca.Pass{IgnoredBy: map[ca.IgnoreReason]int{ca.IgnoredUnsigned: 1}}, nil)
	if after := string(snap.render()); after != before {
		t.Errorf("the snapshot changed after later reports:\n%s\nwas:\n%s", after, before)
	}
}

func sinkAt(m *metrics, path string, log *slog.Logger) *fileSink {
	return &fileSink{m: m, path: path, every: time.Hour, log: log}
}

func TestTheMetricsFileHoldsTheTextOfTheCountsAtEachWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tlmaccess-ca.prom")
	m := fed()
	s := sinkAt(m, path, quiet)
	for _, step := range []string{"first", "second"} {
		s.write()
		got, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory
		if err != nil {
			t.Fatal(err)
		}
		if want := m.snapshot().render(); !bytes.Equal(got, want) {
			t.Errorf("after the %s write the file holds:\n%s\nwant:\n%s", step, got, want)
		}
		m.Judged(ca.Refused)
	}
}

func TestTheMetricsFileIsReadableByOtherUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tlmaccess-ca.prom")
	sinkAt(fed(), path, quiet).write()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("the metrics file has mode %04o; want 0644", fi.Mode().Perm())
	}
}

func TestAMetricsFileThatCannotBeWrittenIsLoggedOnceAndNotFatal(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	s := sinkAt(fed(), filepath.Join(blocker, "sub", "m.prom"), slog.New(slog.NewTextHandler(&logged, nil)))
	s.write()
	s.write()
	if n := strings.Count(logged.String(), "can't be written"); n != 1 {
		t.Errorf("2 failed writes logged %d lines; want 1:\n%s", n, logged.String())
	}
	s.path = filepath.Join(dir, "m.prom")
	s.write()
	if n := strings.Count(logged.String(), "is written again"); n != 1 {
		t.Errorf("a write that works again logged %d lines; want 1:\n%s", n, logged.String())
	}
}
